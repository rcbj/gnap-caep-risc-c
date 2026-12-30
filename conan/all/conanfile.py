import os
import shutil
import subprocess

from conan import ConanFile
from conan.errors import ConanInvalidConfiguration
from conan.tools.build import check_min_cppstd, stdcpp_library
from conan.tools.cmake import CMake, CMakeDeps, CMakeToolchain, cmake_layout
from conan.tools.scm import Version
from conan.tools.files import copy, get, rmdir

required_conan_version = ">=2.1"


class IyaGnapCaepRiscConan(ConanFile):
    name = "iya-gnap-caep-risc"
    description = "Server-side GNAP (RFC 9635) client for C and C++, with key-bound tokens and a CAEP and RISC Shared Signals receiver"
    license = "MIT"
    url = "https://github.com/conan-io/conan-center-index"
    homepage = "https://github.com/rcbj/gnap-caep-risc-c"
    topics = ('gnap', 'oauth', 'caep', 'risc', 'shared-signals', 'authorization')
    package_type = "library"
    settings = "os", "arch", "compiler", "build_type"
    options = {
        "shared": [True, False],
        "fPIC": [True, False],
        # The embedded iya-sts PEP: iya-pep-c, fetched by CMake at the commit
        # CMakeLists.txt pins. False builds the library without it, and a
        # configuration with a pep section is then refused at load.
        "pep": [True, False],
    }
    default_options = {
        "shared": False,
        "fPIC": True,
        "pep": True,
    }
    implements = ["auto_shared_fpic"]

    def layout(self):
        cmake_layout(self, src_folder="src")

    def requirements(self):
        # libjwt >= 3.8.0 is not in ConanCenter at that version, so it is not
        # a requirement here: CMake finds it through pkg-config. Where the
        # system does not package it, scripts/build-crypto-deps.sh builds it,
        # pinned and checksummed, into a prefix; set PKG_CONFIG_PATH to its
        # lib/pkgconfig. Run it with OPENSSL_PREFIX set to this recipe's resolved
        # openssl package folder, so every library links the same OpenSSL. validate() refuses the build when it cannot be found.
        self.requires("openssl/[>=3.5 <4]")

    def validate(self):
        check_min_cppstd(self, 17)
        # POSIX sockets and threads; the library has not been ported to Windows.
        if self.settings.os == "Windows":
            raise ConanInvalidConfiguration(f"{self.ref} does not support Windows yet")
        # From 0.5.0 on, libjwt carries the standard JOSE rows.
        if Version(self.version) >= "0.5.0" and (shutil.which("pkg-config") is None or subprocess.run(
                ["pkg-config", "--atleast-version=3.8.0", "libjwt"]).returncode != 0):
            raise ConanInvalidConfiguration(
                f"{self.ref} needs libjwt >= 3.8.0 through pkg-config; "
                "scripts/build-crypto-deps.sh in the source tree builds it")

    def build_requirements(self):
        self.tool_requires("cmake/[>=3.16 <4]")

    def source(self):
        get(self, **self.conan_data["sources"][self.version], strip_root=True)

    def generate(self):
        tc = CMakeToolchain(self)
        tc.cache_variables["IYA_GNAP_BUILD_TESTS"] = False
        tc.cache_variables["IYA_GNAP_BUILD_PROGRAMS"] = False
        tc.cache_variables["IYA_GNAP_PEP"] = bool(self.options.pep)
        tc.generate()
        CMakeDeps(self).generate()

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()

    def package(self):
        copy(self, "LICENSE", self.source_folder, os.path.join(self.package_folder, "licenses"))
        cmake = CMake(self)
        cmake.install()
        rmdir(self, os.path.join(self.package_folder, "lib", "cmake"))

    def package_info(self):
        self.cpp_info.set_property("cmake_file_name", "iya_gnap")
        self.cpp_info.set_property("cmake_target_name", "iya::gnap")
        # libiya_pep is installed beside libiya_gnap, which links it.
        self.cpp_info.libs = ["iya_gnap", "iya_pep"] if self.options.pep else ["iya_gnap"]
        if self.settings.os in ["Linux", "FreeBSD"]:
            self.cpp_info.system_libs.append("pthread")
        if not self.options.shared:
            libcxx = stdcpp_library(self)
            if libcxx:
                self.cpp_info.system_libs.append(libcxx)
