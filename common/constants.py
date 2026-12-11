PRODUCT = "innefu-analytics"          # the product this licensing protects
LICENSE_PREFIX = "INNEFU-LIC2"        # format marker at the start of every license key
ASSET_FORMAT = "INNEFU-ASSET2"        # format marker of encrypted service data files
FINGERPRINT_SALT = "innefu-offline-license-v1"

# Short license periods limit what any bypass can gain to one period.
DEFAULT_LICENSE_DAYS = 90
MAX_LICENSE_DAYS = 92                 # longer needs an explicit --allow-long at the office
DEFAULT_GRACE_DAYS = 15

# Service data is encrypted in small chunks; only one chunk is in memory at a time.
ASSET_CHUNK_RECORDS = 2

# Files covered by the signed code manifest (sources and compiled modules).
CODE_DIRS = ("client", "common")
CODE_SUFFIXES = (".py", ".so", ".pyd")
SUSPICIOUS_SUFFIXES = (".py", ".so", ".pyd", ".pyc")   # any unsigned one of these blocks the client
