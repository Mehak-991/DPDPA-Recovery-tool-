"""Structured exceptions raised by the sampling layer.

Messages only ever contain metadata (table / column identifiers, dialect names, error
class names). They never contain sampled values, so they are safe to log.
"""


class SamplingError(Exception):
    """Base class for every error raised while sampling a source table."""


class InvalidIdentifierError(SamplingError, ValueError):
    """A schema, table or column name failed identifier validation."""


class SampleLimitError(SamplingError, ValueError):
    """The requested sample size is outside ``1..HARD_MAX_SAMPLE_ROWS``."""


class UnsupportedDialectError(SamplingError):
    """The engine's database dialect does not match the sampler being used."""


class TableNotFoundError(SamplingError):
    """The requested table does not exist (or is not visible to the scanning user)."""


class ColumnNotFoundError(SamplingError):
    """One or more requested columns do not exist in the table."""


class MissingPrimaryKeyError(SamplingError):
    """Primary-key range sampling was requested on a table without a primary key."""


class UnsupportedPrimaryKeyError(SamplingError):
    """The table's primary key cannot be used for range sampling.

    Range sampling needs a single-column integer primary key.
    """


class SamplingQueryError(SamplingError):
    """The database rejected or failed a sampling query.

    The underlying driver exception is deliberately not chained, because driver
    messages can echo parameter or row values. Only its class name is kept.
    """

    def __init__(self, message: str, *, cause_type: str | None = None) -> None:
        super().__init__(message)
        self.cause_type = cause_type
