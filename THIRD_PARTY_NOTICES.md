# Third-party notices for the Windows distribution

BSR includes the following third-party files under their own licenses. The
BSR GPLv2 notice applies to BSR. Keep these notices, license texts and source
packages with the corresponding Windows binaries when redistributing them.

In the source tree, the license directory is `licenses/` next to this
document. In a Windows installation, this document is in the license
directory. All paths below are relative to that directory.

## Cygwin runtime

- `cygwin1.dll` comes from Cygwin x86_64 package `cygwin-2.10.0-1`.
  The Cygwin DLL is generally licensed under LGPL-3.0-or-later with the
  Cygwin linking exception. Individual files may carry additional terms.
  See `CYGWIN_LICENSE`, `LGPL-3.0.txt`, `GPL-3.0.txt`, `COPYING.NEWLIB`
  and the copyright notices in the source files.
- Source package: `sources/cygwin-2.10.0-1-src.tar.xz`.
- Project: https://cygwin.com/licensing.html

## GNU libiconv

- `cygiconv-2.dll` comes from Cygwin x86_64 package `libiconv2-1.14-3`.
  GNU libiconv is copyright Free Software Foundation, Inc. and other
  contributors. The library is licensed under LGPL-2.0-or-later.
  See `LGPL-2.0.txt` and the notices in the source files.
- Source package: `sources/libiconv-1.14-3-src.tar.xz`.
- Project: https://www.gnu.org/software/libiconv/

## GNU gettext runtime

- `cygintl-8.dll` comes from Cygwin x86_64 package `libintl8-0.19.8.1-2`.
  GNU libintl is copyright Free Software Foundation, Inc. and other
  contributors. The runtime library is licensed under LGPL-2.1-or-later.
  See `LGPL-2.1.txt` and the notices in the source files.
- Source package: `sources/gettext-0.19.8.1-2-src.tar.xz`.
- Project: https://www.gnu.org/software/gettext/

## Library sources and rebuilding

The three source packages contain the original source archives, Cygwin
build recipes (`.cygport`) and any package patches. They are included
locally at no additional charge. SHA-256 digests are in `sources/SHA256SUMS`.
The packages were archived in the [Cygwin Time Machine snapshot of
28 April 2018](http://ctm.crouchingtigerhiddenfruitbat.org/pub/cygwin/circa/64bit/2018/04/28/131632/index.html).

For each library, unpack its source package in a separate build directory.
Review its recipe and install the corresponding build dependencies in an
appropriate Cygwin x86_64 build environment. Use cygport with the supplied
recipe to prepare, compile, install into a staging directory and package
the library. The distributed libiconv and libintl DLLs have rebased PE
addresses and updated header timestamps relative to the packaged DLLs.
These changes do not require changes to the library sources.

## Info-ZIP

The Windows support utility uses `zip.exe` (Zip 3.0).
Copyright (c) 1990-2008 Info-ZIP. All rights reserved.
See `Info-ZIP.txt` for the full definition of Info-ZIP, disclaimer and
redistribution terms included in this executable.
Project: https://infozip.sourceforge.net/Zip.html
