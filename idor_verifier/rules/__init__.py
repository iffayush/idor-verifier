"""Every rule is a function that takes a Project and yields Findings."""

from . import ineffective_filter, missing_owner_check

ALL = (ineffective_filter.check, missing_owner_check.check)
