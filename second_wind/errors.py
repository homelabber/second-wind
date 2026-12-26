"""The one exception type whose message is meant for the person using the program."""


class BackupError(Exception):
    """An expected failure, shown to the operator without a traceback."""


class Unreadable(BackupError):
    """One file on the storage is not what this program writes there: too large, a link, or not a normal file."""
