# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT


class ServiceError(Exception):
    """A control or sync operation failed. run, when set, is the run as it stands after the failure."""

    run = None


class InvalidInput(ServiceError):
    """The caller's input was refused before anything was sent to ARTEX."""


class UnknownOutcome(ServiceError):
    """ARTEX may or may not have created the task; submitting again reconciles it by name."""


class VerifierError(ServiceError):
    """The evidence verifier could not run; this says nothing about the archive."""


class SyncError(ServiceError):
    """A sync failed part-way. Progress up to the failure is kept; result counts it."""

    def __init__(self, message, result):
        super().__init__(message)
        self.result = result
