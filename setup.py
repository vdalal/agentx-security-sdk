import os
import re
from setuptools import setup, find_packages
from setuptools.command.build_py import build_py as _build_py
from setuptools.command.sdist import sdist as _sdist

# `__released__` is stamped with the BUILD date, so it is never hand-edited and the publish
# carries no deadline. Full reasoning in build_stamp.py, which is kept OUT of this file so it
# can be tested without executing setup().
from build_stamp import stamp_file


class build_py(_build_py):
    """Stamps the WHEEL. `build_py` has already copied the package into build/lib."""

    def run(self):
        _build_py.run(self)
        # 🔴 AN EDITABLE INSTALL HAS NO BUILD TREE TO STAMP, AND STAMPING IS NOT WANTED THERE.
        # setuptools sets `editable_mode` and does not populate `build_lib`, so the path below does
        # not exist and `stamp_file` RAISES by design. setuptools currently swallows that and
        # silently discards this whole command, while warning that the behaviour will change -- at
        # which point `pip install -e .` fails outright. The draft CI workflow and the
        # quickstart-audit flow both use editable installs, so that is a real path.
        # Returning early is the CORRECT answer rather than a workaround: there is no artifact to
        # date, and someone working in the tree should read the in-tree default.
        if getattr(self, "editable_mode", False):
            return
        stamp_file(os.path.join(self.build_lib, "agentx_sdk", "__init__.py"))


class sdist(_sdist):
    """Stamps the SDIST too, which the wheel hook cannot reach. An sdist install is rare
    (PyPI serves the py3-none-any wheel to almost everyone) but it is not impossible, and an
    unstamped sdist would carry the cut date and nag its user on day one."""

    def make_release_tree(self, base_dir, files):
        _sdist.make_release_tree(self, base_dir, files)
        target = os.path.join(base_dir, "agentx_sdk", "__init__.py")
        # make_release_tree HARD-LINKS by default, so writing through the link would edit the
        # SOURCE tree. Replace the link with a real copy first. Verified by building with a
        # deliberately wrong in-tree date and checking the source afterwards.
        if os.path.exists(target):
            os.unlink(target)
            self.copy_file(os.path.join("agentx_sdk", "__init__.py"), target, link=None)
        stamp_file(target)


def _read_version():
    """Single source of truth: read __version__ from agentx_sdk/__init__.py (regex, no
    import, so the build never depends on the package importing cleanly). Prevents the
    drift that shipped `agentx-mcp --version` as a stale 0.4.2 while the wheel was 0.4.4:
    bump the version in ONE place (__init__.py) and setup.py + `--version` follow."""
    here = os.path.abspath(os.path.dirname(__file__))
    with open(os.path.join(here, "agentx_sdk", "__init__.py"), encoding="utf-8") as f:
        match = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', f.read(), re.M)
    if not match:
        raise RuntimeError("Unable to find __version__ in agentx_sdk/__init__.py")
    return match.group(1)


# Safely read README.md if it exists, otherwise use a default string
long_description = "Catch your AI agents breaking your rules. Steer them to finish the job. With no key, built-in checks watch each wrapped tool call until you turn on blocking; with an AgentX key, your team's rules are checked too."
if os.path.exists("README.md"):
    with open("README.md", "r", encoding="utf-8") as fh:
        long_description = fh.read()

setup(
    name="agentx-security-sdk",
    version=_read_version(),
    author="AgentX Core Team",
    author_email="founders@agentx-core.com",
    description="Catch your AI agents breaking your rules. Steer them to finish the job. With no key, built-in checks watch each wrapped tool call until you turn on blocking; with an AgentX key, your team's rules are checked too.",
    keywords="ai-agents, agent-security, llm-security, ai-firewall, prompt-injection, "
             "guardrails, llm-guardrails, agent-guardrails, tool-use, autonomous-agents, "
             "mcp, ai-safety, self-healing",
    license="MIT",
    # Ship ONLY the SDK's MIT license. Pinned explicitly so setuptools' default
    # glob does NOT pull the repo-root proprietary LICENSE into the SDK wheel.
    license_files=["agentx_sdk/LICENSE"],
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://agentx-core.com",
    project_urls={
        "Homepage": "https://agentx-core.com",
        "Get Started": "https://agentx-core.com/gateway",
        "Source": "https://github.com/vdalal/agentx-security-sdk",
    },
    packages=find_packages(include=["agentx_sdk", "agentx_sdk.*"]),
    # The evidence file's words (`agentx evidence`): data, not code, so it is named here or it
    # would be left out of the wheel.
    # `agentx run`'s start-up file is not in a package (Python imports it by its folder being on
    # PYTHONPATH), so it is named too.
    package_data={"agentx_sdk": ["evidence_words.json", "sensitive_identifiers.json",
                                 "matcher/demo/*", "_boot/sitecustomize.py"]},
    install_requires=[
        "requests>=2.25.0",
        # Time zone data, for `agentx match` on a calendar: Windows has none Python can read, so
        # without it every Outlook event stays in its own unconverted zone. Data only, no code;
        # where the system has zone data, Python reads the system's first.
        "tzdata",
    ],
    # 💡 THE observabilty entrypoint mapping hook
    entry_points={
        'console_scripts': [
            'agentx=agentx_sdk.cli:main',
            # Zero-code MCP-server wedge: wrap a real MCP server's command in
            # `agentx-mcp` to screen every tools/call through the keyless shield.
            'agentx-mcp=agentx_sdk.mcp_proxy:main',
        ],
    },
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Topic :: Software Development :: Libraries :: Python Modules",
        "Topic :: Software Development :: Quality Assurance",
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.10",
    cmdclass={"build_py": build_py, "sdist": sdist},
)
