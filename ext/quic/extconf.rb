# frozen_string_literal: true

require "mkmf"
require "mini_portile2"
require "shellwords"
require "fileutils"

NGTCP2_VERSION = "1.26.0"
NGTCP2_SHA256 = "85174d674e7f8fd911a827c6e483fd417b21b1f54d7853dac464cee446c8d35f"
# The picotls revision that ngtcp2 1.26.0 is tested against (see ngtcp2's README).
PICOTLS_COMMIT = "a2d95de4c875d6dcb27658e476e3b624f4381bf0"
PICOTLS_SHA256 = "d54263601c4652ef28451533bb2e2fae3f5f44aff54338cf5110b9c12c4bab3a"
# Bump when ext/quic/patches/picotls/ or PicotlsRecipe::SOURCES changes;
# installed? only checks for the archive.
PICOTLS_PATCH_LEVEL = "p2"

# mini_portile2 downloads and installs into ports/ at the root of the
# package, as sqlite3-ruby does, rather than under the build directory:
# there it would be in tmp/, which rake clobber removes, and CI could not
# keep it. A library already installed there is not built again (cook
# always would), so a change to how one is built needs a new version
# string (PICOTLS_PATCH_LEVEL for picotls) or ports/ removed.
PORTS_DIR = File.expand_path(File.join(__dir__, "..", "..", "ports"))

# Locate the host's libcrypto. ngtcp2 and picotls are vendored and statically
# linked, but the crypto primitives and X.509 come from whatever OpenSSL (or
# LibreSSL) the system provides, linked dynamically. Sharing one libcrypto with
# Ruby's own openssl extension is the point: two copies in one process
# interpose on each other's global symbols.
#
# Everything downstream resolves OpenSSL through pkg-config -- this file,
# ngtcp2's configure, and the `openssl` entry in libngtcp2_crypto_picotls.pc's
# Requires.private -- so --with-openssl-dir is honoured by putting its prefix
# on PKG_CONFIG_PATH once, here. That keeps all three agreeing on one install
# instead of each making its own choice.
_openssl_incdir, openssl_libdir = dir_config("openssl")
if openssl_libdir
  ENV["PKG_CONFIG_PATH"] =
    [File.join(openssl_libdir, "pkgconfig"), ENV["PKG_CONFIG_PATH"]].compact.join(File::PATH_SEPARATOR)
end

unless pkg_config("openssl")
  abort "OpenSSL not found. Install its development package (libssl-dev, " \
        "openssl-devel, ...), or point at a prefix whose lib/pkgconfig holds " \
        "openssl.pc with --with-openssl-dir=/path."
end
# picotls is compiled by hand below and needs the include path on its own.
openssl_cflags = pkg_config("openssl", "cflags-only-I").to_s.strip

# picotls has no release tarballs, and its CMake build needs the picotest
# submodule, which GitHub archive tarballs do not contain. Build only what
# quic.so uses into a single libpicotls.a: the core and the OpenSSL-API
# backend. The core's lib/pembase64.c, a PEM loader, is left out; the server
# reads its certificates with libcrypto instead.
class PicotlsRecipe < MiniPortile
  SOURCES = %w[lib/picotls.c lib/hpke.c lib/openssl.c].freeze

  attr_accessor :openssl_cflags

  def configure
  end

  def configured?
    true
  end

  def compile
    cflags = %w[-std=gnu99 -O2 -fPIC -fvisibility=hidden -Iinclude] + openssl_cflags.to_s.shellsplit
    objects = SOURCES.map do |src|
      obj = File.basename(src, ".c") + ".o"
      execute("compile", [*cc_cmd.shellsplit, *cflags, "-c", src, "-o", obj])
      obj
    end
    ar = (ENV["AR"] || RbConfig::CONFIG["AR"] || "ar").shellsplit
    execute("compile", [*ar, "rcs", "libpicotls.a", *objects])
  end

  def install
    FileUtils.mkdir_p([lib_path, include_path])
    FileUtils.cp(File.join(work_path, "libpicotls.a"), lib_path)
    FileUtils.cp_r(Dir.glob(File.join(work_path, "include", "*")), include_path)
  end

  def installed?
    File.exist?(File.join(lib_path, "libpicotls.a"))
  end
end

picotls = PicotlsRecipe.new("picotls", "#{PICOTLS_COMMIT[0, 7]}-#{PICOTLS_PATCH_LEVEL}")
picotls.target = PORTS_DIR
picotls.files = [{
  url: "https://github.com/h2o/picotls/archive/#{PICOTLS_COMMIT}.tar.gz",
  sha256: PICOTLS_SHA256
}]
picotls.patch_files = Dir.glob(File.join(__dir__, "patches", "picotls", "*.patch")).sort
picotls.openssl_cflags = openssl_cflags
picotls.cook unless File.exist?(picotls.path)
# Deliberately no picotls.activate: mkmf_config passes -I/-L below, and not
# activating keeps the extra directory out of CPATH.

ngtcp2 = MiniPortile.new("ngtcp2", NGTCP2_VERSION)
ngtcp2.target = PORTS_DIR
ngtcp2.files = [{
  url: "https://github.com/ngtcp2/ngtcp2/releases/download/v#{NGTCP2_VERSION}/ngtcp2-#{NGTCP2_VERSION}.tar.gz",
  sha256: NGTCP2_SHA256
}]
ngtcp2.configure_options = [
  "--enable-lib-only",
  "--disable-shared",
  "--with-pic",
  # Skip the quictls/libressl/ossl helpers; only libngtcp2_crypto_picotls.
  "--without-openssl",
  "--with-picotls",
  # crypto/picotls declares lib_LIBRARIES, not lib_LTLIBRARIES, so it is built
  # by plain ar rather than libtool and --with-pic does not reach it. Without
  # -fPIC the archive cannot be linked into quic.so.
  "CFLAGS=-g -O2 -fPIC",
  "PICOTLS_CFLAGS=-I#{picotls.include_path}",
  "PICOTLS_LIBS=-L#{picotls.lib_path} -lpicotls"
]
# ngtcp2 still probes for OpenSSL under --without-openssl: its picotls check
# links the conftest against libcrypto. It finds it through the same
# PKG_CONFIG_PATH set above, which the configure subprocess inherits.
ngtcp2.cook unless File.exist?(ngtcp2.path)
ngtcp2.activate

# Wire the vendored static archives into mkmf in reverse dependency order.
# mkmf_config prepends to $libs, so the leftmost entry on the final link line
# ends up being the last one added here, satisfying static-link ordering:
# ngtcp2_crypto_picotls -> ngtcp2 -> picotls -> the -lssl -lcrypto that
# pkg_config("openssl") already put there.
#
# Deliberately not the `pkg:` form. Resolving libngtcp2_crypto_picotls.pc
# would follow its `Requires.private: libngtcp2, openssl` with
# `pkg-config --static`, which drags in the host libcrypto's own static
# dependency list (on Ubuntu: -l:libjitterentropy.a -lz -lzstd). Those belong
# to a static libcrypto we are not linking, and the archives they name are
# often not even installed. The recipe's own include/lib paths are all we
# need.
picotls.mkmf_config(static: "picotls")
ngtcp2.mkmf_config(static: "ngtcp2")
ngtcp2.mkmf_config(static: "ngtcp2_crypto_picotls")

# picotls's OpenSSL backend, and the X25519 patch in ext/quic/patches/picotls/,
# both need the raw public key API introduced in OpenSSL 1.1.1. LibreSSL
# reports 0x20000000L here, so one check covers both.
abort "OpenSSL 1.1.1 or later is required" unless try_compile(<<~C)
  #include <openssl/opensslv.h>
  #if OPENSSL_VERSION_NUMBER < 0x10101000L
  #error OpenSSL is too old
  #endif
  int main(void) { return 0; }
C
abort "ngtcp2 header missing" unless have_header("ngtcp2/ngtcp2.h")
abort "picotls header missing" unless have_header("picotls.h")
abort "picotls/openssl.h missing" unless have_header("picotls/openssl.h")
abort "ngtcp2_crypto_picotls header missing" unless have_header("ngtcp2/ngtcp2_crypto_picotls.h")
abort "picotls was built without X25519 (patch not applied?)" unless try_compile(<<~C)
  #include <picotls/openssl.h>
  #if !PTLS_OPENSSL_HAVE_X25519
  #error X25519 unavailable
  #endif
C
# ngtcp2_conn_client_new and most other ngtcp2 entry points are exposed as
# ABI-versioned macros, so use non-macro symbols for link verification.
abort "libngtcp2 not linkable" unless have_func("ngtcp2_version", "ngtcp2/ngtcp2.h")
abort "libngtcp2_crypto_picotls not linkable" unless
  have_func("ngtcp2_crypto_picotls_configure_client_context", %w[picotls.h ngtcp2/ngtcp2_crypto_picotls.h])
abort "libcrypto not linkable" unless have_func("OpenSSL_version", "openssl/crypto.h")

# picotls has neither a version macro nor releases, so QUIC.library_versions
# reports the commit the extension was built against.
append_cflags("-DQUIC_PICOTLS_COMMIT=\\\"#{PICOTLS_COMMIT}\\\"")
append_cflags("-fvisibility=hidden")
append_ldflags("-Wl,--exclude-libs,ALL")  # Unexport symbols from statically linked libraries

# quic/ext.h, the C function table other extensions (the http3 gem) build
# against. It ships in the gem; QUIC::EXT_INCLUDE_DIR points them here.
append_cppflags("-I#{File.expand_path("include", __dir__)}")

create_makefile("quic/quic")
