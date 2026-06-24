#!/usr/bin/env ruby
# frozen_string_literal: true

# vault.rb — edit an encrypted text file in Vim, Rails-credentials style.
#
#   ruby vault.rb [path]                    # edit (default path: secrets.vault)
#   ruby vault.rb change-password [path]    # re-key without editing contents
#
# Crypto: AES-256-GCM (authenticated) with a key derived from your password
# via scrypt. On a missing file you set a new password; otherwise you unlock,
# edit in Vim, and the file is re-encrypted when you save & quit.

require "openssl"
require "io/console" # gives us $stdin.getpass (no-echo password entry)
require "base64"
require "tempfile"

MAGIC   = "VAULT1"          # format marker, so the layout can evolve later
SALT_LEN = 16               # 128-bit random salt for the KDF
IV_LEN   = 12               # 96-bit nonce, the recommended size for GCM
TAG_LEN  = 16               # 128-bit GCM authentication tag

# scrypt cost parameters. N is the main work factor (must be a power of two);
# 2**16 is a strong interactive setting that still unlocks in well under a second.
KDF = { N: 2**16, r: 8, p: 1, length: 32 }.freeze

# Stretch the password into a 32-byte AES key. The same password + same salt
# always yields the same key; a different salt yields a different key, which is
# why we generate a fresh salt every time we encrypt.
def derive_key(password, salt)
  OpenSSL::KDF.scrypt(password, salt: salt, **KDF)
end

# Returns the raw bytes to write to disk: MAGIC + salt + iv + tag + ciphertext,
# base64-encoded so the file stays copy-paste friendly.
def encrypt(plaintext, password)
  salt = OpenSSL::Random.random_bytes(SALT_LEN)
  key  = derive_key(password, salt)

  cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
  cipher.key = key
  iv = cipher.random_iv # 12 bytes, set by the cipher itself
  cipher.auth_data = MAGIC # bind the version marker into the auth tag

  ciphertext = cipher.update(plaintext) + cipher.final
  blob = MAGIC + salt + iv + cipher.auth_tag(TAG_LEN) + ciphertext
  Base64.strict_encode64(blob)
end

# Inverse of #encrypt. Raises OpenSSL::Cipher::CipherError if the password is
# wrong or the file was tampered with — GCM verifies this for us.
def decrypt(file_contents, password)
  blob = Base64.strict_decode64(file_contents.strip)

  marker = blob.byteslice(0, MAGIC.bytesize)
  raise "Unrecognized file format" unless marker == MAGIC

  offset = MAGIC.bytesize
  salt = blob.byteslice(offset, SALT_LEN);          offset += SALT_LEN
  iv   = blob.byteslice(offset, IV_LEN);            offset += IV_LEN
  tag  = blob.byteslice(offset, TAG_LEN);           offset += TAG_LEN
  ciphertext = blob.byteslice(offset..) || ""

  cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
  cipher.key = derive_key(password, salt)
  cipher.iv = iv
  cipher.auth_tag = tag
  cipher.auth_data = MAGIC

  cipher.update(ciphertext) + cipher.final
end

# Prompt without echoing. $stdin.getpass falls back gracefully if not a TTY.
def prompt_password(label)
  $stdin.getpass("#{label}: ")
end

# Open `text` in Vim through a locked-down tempfile, then return whatever the
# user saved. The plaintext is wiped from disk before the file is unlinked.
def edit_in_vim(text)
  tmp = Tempfile.new(["vault", ".txt"])
  begin
    File.chmod(0o600, tmp.path) # readable only by the current user
    tmp.write(text)
    tmp.flush

    # `system` blocks until Vim exits, handing the terminal over cleanly.
    # The flags keep the plaintext from leaking into Vim's auxiliary files:
    #   -n              no swap file (.swp) — Vim keeps the buffer in memory
    #   -i NONE         no viminfo (would record file path, marks, registers)
    #   set noundofile  no persistent undo history (.un~)
    #   nobackup/nowritebackup  no backup copy of the original
    system("vim", "-n", "-i", "NONE",
           "-c", "set noundofile nobackup nowritebackup",
           tmp.path) || abort("Could not launch vim")

    File.read(tmp.path)
  ensure
    # Overwrite the bytes before deleting so the plaintext isn't trivially
    # recoverable, then remove the file.
    size = File.size(tmp.path)
    File.write(tmp.path, "\0" * size) if size.positive?
    tmp.close
    tmp.unlink
  end
end

# Prompt for the password and decrypt an existing vault. Aborts on a wrong
# password — which is also what gates `change-password`: you can't get past
# this without the old password, because GCM won't decrypt without it.
def unlock(path)
  password = prompt_password("Password to unlock #{path}")
  begin
    [decrypt(File.read(path), password), password]
  rescue OpenSSL::Cipher::CipherError
    abort("Wrong password, or the file is corrupted/tampered with.")
  end
end

# Ask for a password twice and confirm the two entries match.
def new_password(label)
  password = prompt_password(label)
  confirm  = prompt_password("Confirm password")
  abort("Passwords did not match.") unless password == confirm
  password
end

# Encrypt and write atomically: write to a sibling temp file, then rename into
# place so a crash mid-write can never leave a half-written (unreadable) vault.
def write_vault(path, plaintext, password)
  tmp_path = "#{path}.tmp"
  File.open(tmp_path, "w", 0o600) { |f| f.write(encrypt(plaintext, password)) }
  File.rename(tmp_path, path)
end

# Default command: unlock (or create), edit in Vim, re-encrypt on save.
def edit_command(path)
  if File.exist?(path)
    plaintext, password = unlock(path)
  else
    warn("#{path} does not exist — creating a new vault.")
    password = new_password("Choose a new password")
    plaintext = ""
  end

  edited = edit_in_vim(plaintext)

  if edited == plaintext
    puts "No changes — file left untouched."
    return
  end

  write_vault(path, edited, password)
  puts "Saved and encrypted #{path}."
end

# Re-key an existing vault. Requires the current password (enforced by unlock),
# then re-encrypts the same contents under a fresh password — no Vim involved.
def change_password_command(path)
  abort("#{path} does not exist — nothing to re-key.") unless File.exist?(path)

  plaintext, = unlock(path) # proves knowledge of the OLD password
  password = new_password("Choose a new password")

  write_vault(path, plaintext, password)
  puts "Password changed for #{path}."
end

USAGE = <<~TEXT
  vault.rb — edit an encrypted text file in Vim (AES-256-GCM + scrypt).

  Usage:
    ruby vault.rb [path]                  Unlock & edit in Vim, re-encrypt on save.
                                          Creates the file if it doesn't exist.
    ruby vault.rb change-password [path]  Re-key the vault (asks for the old password).
    ruby vault.rb help | -h | --help      Show this message.

  The default path is "secrets.vault" when none is given.
TEXT

def main
  case ARGV.first
  when "help", "-h", "--help"
    puts USAGE
  when "change-password"
    change_password_command(ARGV[1] || "secrets.vault")
  else
    edit_command(ARGV[0] || "secrets.vault")
  end
end

main if __FILE__ == $PROGRAM_NAME
