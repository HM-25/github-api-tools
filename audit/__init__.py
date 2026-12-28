"""The rules of repo_audit. Importing a module registers its rules."""

from . import code, dependencies, files, github, python, security, workflows  # noqa: F401
