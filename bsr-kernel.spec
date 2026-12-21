# Conditionals
%bcond_with modsign

# disable debug pakage build
%define debug_package %{nil}
%define __strip /bin/true
%define _unpackaged_files_terminate_build 0

# only SUSE builds should honor an explicit kdir override.
%if %{defined suse_kernel_module_package}
%define bsr_resolve_ksrc() \
    ksrc="%{kernel_source $flavor}" ; \
    if [ -n "%{?kdir}" ]; then \
        kdir_base="%{?kdir}" ; \
        kdir_base="${kdir_base%/}" ; \
        if [ "$flavor" = "default" ]; then \
            ksrc="$kdir_base" ; \
        else \
            kdir_flavor="${kdir_base%/default}/$flavor" ; \
            if [ -d "$kdir_flavor" ]; then \
                ksrc="$kdir_flavor" ; \
            fi ; \
        fi ; \
    fi
%else
%define bsr_resolve_ksrc() \
    ksrc="%{kernel_source $flavor}"
%endif

Name: bsr-kernel
Summary: Kernel driver for BSR
Version: 1.7.16.0
# do not modify Release field
Release: 1%{?dist}

# always require a suitable userland
# Requires: 

%global tarball_version %(echo "%{version}" | sed -e "s,%{?dist}$,,")
Source: bsr-%{tarball_version}.tar.gz
License: GPLv2+
Group: System Environment/Kernel
# URL: 
BuildRoot: %(mktemp -ud %{_tmppath}/%{name}-%{version}-XXXXXX)
# support for suse
%if ! %{defined suse_version}
BuildRequires: redhat-rpm-config
%endif
%if %{defined kernel_module_package_buildreqs}
BuildRequires: %kernel_module_package_buildreqs
%endif

%description
This module is the kernel-dependent driver for BSR.  This is split out so
that multiple kernel driver versions can be installed, one for each
installed kernel.

%prep
%setup -q -n bsr-%{tarball_version}

# support for suse
%if %{defined suse_kernel_module_package}
# Support also sles10, where kernel_module_package was not yet defined.
# In sles11, suse_k_m_p became a wrapper around k_m_p.

# support for suse
%if 0%{?suse_version} < 1110
# We need to exclude some flavours on sles10 etc,
# or we hit an rpm internal buffer limit.
%suse_kernel_module_package -n bsr -f filelist-suse -p preamble-suse kdump kdumppae vmi vmipae um
%else
%suse_kernel_module_package -n bsr -f filelist-suse -p preamble-suse
%endif
%else
# Concept stolen from sles kernel-module-subpackage:
# include the kernel version in the package version,
# so we can have more than one kmod-bsr.
# Needed, because even though kABI is still "compatible" in RHEL 6.0 to 6.1,
# the actual functionality differs very much: 6.1 does no longer do BARRIERS,
# but wants FLUSH/FUA instead.
# For convenience, we want both 6.0 and 6.1 in the same repository,
# and have yum/rpm figure out via dependencies, which kmod version should be installed.
# This is a dirty hack, non generic, and should probably be enclosed in some "if-on-rhel6".
# modified to use the appropriate preamble according to uek
%define _this_uek_kmp_version %(echo %kernel_version | grep -o 'uek.*' || echo '')
%define _this_kmp_version %{version}_%(echo %kernel_version | sed -r 'y/-/_/; s/\.el.\.(x86_64|i.86)$//;')
%define _this_amzn_kmp_version %(echo %kernel_version | grep -o 'amzn.*' || echo '')
%if %{defined _this_uek_kmp_version} && "%{_this_uek_kmp_version}" != ""
# weak-updates for recognized Oracle Linux 7+ UEK builds.
# Avoid backslashes: RPM removes one escaping layer from a macro definition.
%define _bsr_uek_os_major %(echo %{kernel_version} | sed -nE '/^[0-9]+[.][0-9]+[.][0-9]+-[0-9.]+[.]el[0-9]+uek[.](x86_64|aarch64)$/ { s/.*[.]el//; s/uek[.].*//; p; }')
%if 0%{?_bsr_uek_os_major} >= 7
%kernel_module_package -s build/linux/kmodtool-bsr-uek -v %_this_kmp_version -n bsr -f filelist-redhat -p preamble-uek
%else
%kernel_module_package -v %_this_kmp_version -n bsr -f filelist-redhat -p preamble-uek
%endif
%else
%if %{defined _this_amzn_kmp_version} && "%{_this_amzn_kmp_version}" != ""
%kernel_module_package -v %_this_kmp_version -n bsr -f filelist-redhat -p preamble-amzn
%else
%kernel_module_package -s build/linux/kmodtool-bsr -v %_this_kmp_version -n bsr -f filelist-redhat -p preamble
%endif
%endif
%endif




%build
rm -rf obj
mkdir obj
ln -s ../bsr-headers obj/
ln -s ../bsr-platform obj/

for flavor in %flavors_to_build; do
    cp -r bsr obj/$flavor
    %bsr_resolve_ksrc
    #make -C %{kernel_source $flavor} M=$PWD/obj/$flavor
    make -C obj/$flavor %{_smp_mflags} all KDIR=$ksrc
    # module sign for secure boot support
    %if %{with modsign}
    ln -s -f ../pki obj/
    make -C obj/$flavor modsign KDIR=$ksrc
    %endif
done

%install
export INSTALL_MOD_PATH=$RPM_BUILD_ROOT

%if %{defined kernel_module_package_moddir}
export INSTALL_MOD_DIR=%{kernel_module_package_moddir bsr}
%else
# support for suse
%if %{defined suse_kernel_module_package}
export INSTALL_MOD_DIR=updates
%else
export INSTALL_MOD_DIR=extra/bsr
%endif
%endif

# Very likely kernel_module_package_moddir did ignore the parameter,
# so we just append it here. The weak-modules magic expects that location.
[ $INSTALL_MOD_DIR = extra ] && INSTALL_MOD_DIR=extra/bsr

for flavor in %flavors_to_build ; do
    %bsr_resolve_ksrc
    make -C $ksrc modules_install \
	M=$PWD/obj/$flavor
    kernelrelease=$(cat $ksrc/include/config/kernel.release || make -s -C $ksrc kernelrelease)
    find $INSTALL_MOD_PATH/lib/modules -iname 'modules.*' -exec rm {} \;
    mv obj/$flavor/.kernel.config.gz obj/k-config-$kernelrelease.gz
    mv obj/$flavor/Module.symvers ../../RPMS/Module.symvers.$kernelrelease.$flavor.%{_arch}
done
# support for suse
%if %{defined suse_kernel_module_package}
# On SUSE, putting the modules into the default path determined by
# %kernel_module_package_moddir is enough to give them priority over
# shipped modules.
rm -f bsr.conf
%endif
# install public key for secure boot support
%if %{with modsign}
mkdir -p $RPM_BUILD_ROOT/etc/pki/mantech
install -m 0644 pki/bsr_signing_key_pub.der $RPM_BUILD_ROOT/etc/pki/mantech
%endif

mkdir -p $RPM_BUILD_ROOT/var/log/bsr
mkdir -p $RPM_BUILD_ROOT/var/log/bsr/perfmon

mkdir -p $RPM_BUILD_ROOT/etc/depmod.d
echo "override bsr * weak-updates" \
    > $RPM_BUILD_ROOT/etc/depmod.d/bsr.conf

%clean
rm -rf %{buildroot}

%changelog
* Mon Dec 7 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.16.0
- New upstream release.

* Fri Nov 20 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.15.1
- New upstream release.

* Tue Nov 17 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.15.0
- New upstream release.

* Wed Oct 21 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.14.5
- New upstream release.

* Mon Oct 19 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.14.4
- New upstream release.

* Thu Oct 15 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.14.3
- New upstream release.

* Tue Oct 13 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.14.2
- New upstream release.

* Wed Oct 7 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.14.1
- New upstream release.

* Mon Sep 21 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.14.0
- New upstream release.

* Mon Aug 24 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.13.2
- New upstream release.

* Wed Aug 19 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.13.1
- New upstream release.

* Tue Aug 18 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.13.0
- New upstream release.

* Wed Jul 1 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.12.0
- New upstream release.

* Mon Jun 15 2026 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.11.1
- New upstream release.

* Mon Jun 9 2026 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.11.0
- New upstream release.

* Tue Apr 14 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.10.0
- New upstream release.

* Mon Mar 24 2026 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.9.0
- New upstream release.

* Mon Feb 9 2026 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.8.1
- New upstream release.

* Tue Feb 3 2026 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.8.0
- New upstream release.

* Mon Dec 15 2025 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.7.0
- New upstream release.

* Mon Nov 3 2025 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.6.3
- New upstream release.

* Mon Sep 29 2025 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.6.2
- New upstream release.

* Fri Sep 5 2025 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.6.1
- New upstream release.

* Thu Aug 14 2025 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.6.0
- New upstream release.

* Thu Aug 14 2025 Mantech Solution Inc. <bsr@mantech.co.kr> - 1.7.5.0
- New upstream release.

* Fri Jul 18 2025 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.4.5
- New upstream release.

* Mon Jun 16 2025 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.4.4
- New upstream release.

* Wed Mar 19 2025 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.4.3
- New upstream release.

* Tue Mar 11 2025 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.4.2
- New upstream release.

* Wed Feb 26 2025 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.3.6
- New upstream release.

* Mon Feb 17 2025 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.4.1
- New upstream release.

* Wed Feb 5 2025 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.4.0
- New upstream release.

* Fri Dec 6 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.3.4
- New upstream release.

* Fri Nov 22 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.3.3
- New upstream release.

* Thu Nov 14 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.3.2
- New upstream release.

* Thu Nov 7 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.3.1
- New upstream release.

* Fri Nov 1 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.3.0
- New upstream release.

* Mon Sep 30 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.2.2
- New upstream release.

* Fri Sep 20 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.2.1
- New upstream release.

* Tue Sep 10 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.2.0
- New upstream release.

* Wed Aug 28 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.1.1
- New upstream release.

* Thu Aug 1 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.1.0
- New upstream release.

* Thu Jul 4 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.0.7
- New upstream release.

* Tue Jul 2 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.0.6
- New upstream release.

* Thu Jun 27 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.0.5
- New upstream release.

* Thu Jun 20 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.0.4
- New upstream release.

* Fri Jun 14 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.0.3
- New upstream release.

* Thu May 30 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.0.2
- New upstream release.

* Tue May 7 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.0.1
- New upstream release.

* Fri Apr 12 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.7.0.0
- New upstream release.

* Mon Mar 4 2024 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.9.0
- New upstream release.

* Mon Dec 4 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.8.0
- New upstream release.

* Thu Oct 26 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.7.0
- New upstream release.

* Mon Aug 21 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.6.3
- New upstream release.

* Fri Aug 4 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.6.2
- New upstream release.

* Mon Jul 31 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.6.1
- New upstream release.

* Tue Jul 25 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.6.0
- New upstream release.

* Fri Jul 7 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.5.2
- New upstream release.

* Wed Jun 21 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.5.1
- New upstream release.

* Thu Jun 15 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.5.0
- New upstream release.

* Fri May 12 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.4.0
- New upstream release.

* Fri Mar 24 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.3.0-A4
- New upstream release.

* Tue Mar 21 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.3.0-A3
- New upstream release.

* Tue Mar 7 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.3.0-A2
- New upstream release.

* Fri Feb 24 2023 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.3.0-A1
- New upstream release.

* Wed Nov 9 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.2.4-A1
- New upstream release.

* Wed Sep 28 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.2.3-A1
- New upstream release.

* Tue Sep 20 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.2.2-A1
- New upstream release.

* Thu Sep 8 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.2.1-A1
- New upstream release.

* Fri Aug 5 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.2-A5
- New upstream release.

* Wed Aug 3 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.2-A4
- New upstream release.

* Fri Jul 22 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.2-A3
- New upstream release.

* Wed Jun 22 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.2-A2
- New upstream release.

* Fri May 6 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.2-A1
- New upstream release.

* Thu Mar 10 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.1-A9
- New upstream release.

* Wed Mar 2 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.1-A8
- New upstream release.

* Wed Jan 19 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.1-A7
- New upstream release.

* Tue Jan 11 2022 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.1-A6
- New upstream release.

* Fri Dec 17 2021 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.1-A5
- New upstream release.

* Thu Nov 12 2021 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.1-A4
- New upstream release.

* Tue Nov 2 2021 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.1-A3
- New upstream release.

* Wed Oct 20 2021 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.1-A2
- New upstream release.

* Tue Oct 12 2021 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.1-A1
- New upstream release.

* Mon Jul 5 2021 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A13
- New upstream release.

* Thu Jun 3 2021 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A12
- New upstream release.

* Wed May 26 2021 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A11
- New upstream release.

* Wed Apr 7 2021 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A10
- New upstream release.

* Thu Feb 4 2021 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A9
- New upstream release.

* Thu Jan 21 2021 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A8
- New upstream release.

* Wed Jan 6 2021 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A7
- New upstream release.

* Thu Nov 19 2020 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A6
- New upstream release.

* Fri Nov 6 2020 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A5
- New upstream release.

* Mon Aug 31 2020 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A4
- New upstream release.

* Tue Aug 25 2020 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A3
- New upstream release.

* Mon Jul 13 2020 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A2
- New upstream release.

* Mon Jul 6 2020 Man Technology Inc. <bsr@mantech.co.kr> - 1.6-A1
- New upstream release.

* Wed Jun 24 2020 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.0-PREALPHA5
- New upstream release.

* Wed May 06 2020 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.0-PREALPHA4
- New upstream release.

* Mon Jan 06 2020 Man Technology Inc. <bsr@mantech.co.kr> - 1.6.0-PREALPHA3
- New upstream release.
