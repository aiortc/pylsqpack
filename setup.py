import os.path
import sys
import sysconfig

import setuptools

extra_compile_args = []
include_dirs = [
    os.path.join("vendor", "ls-qpack"),
    os.path.join("vendor", "ls-qpack", "deps", "xxhash"),
]
if sys.platform == "win32":
    include_dirs.append(os.path.join("vendor", "ls-qpack", "wincompat"))
else:
    extra_compile_args = ["-std=c99"]

if sysconfig.get_config_var("Py_GIL_DISABLED"):
    define_macros = []
    py_limited_api = False
    options = {}
else:
    define_macros = [("Py_LIMITED_API", "0x030A0000")]
    py_limited_api = True
    options = {"bdist_wheel": {"py_limited_api": "cp310"}}


setuptools.setup(
    ext_modules=[
        setuptools.Extension(
            "pylsqpack._binding",
            define_macros=define_macros,
            extra_compile_args=extra_compile_args,
            include_dirs=include_dirs,
            py_limited_api=py_limited_api,
            sources=[
                "src/pylsqpack/binding.c",
                "vendor/ls-qpack/lsqpack.c",
                "vendor/ls-qpack/deps/xxhash/xxhash.c",
            ],
        ),
    ],
    options=options,
)
