# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's private vulnerability reporting on
this repository (the tab Security, then Report a vulnerability) or by email to
contact@votura.io, and not in a public issue. We will acknowledge the report, and agree with
you on a fix and on the time of its disclosure.

A vulnerability here is a gap between what the documentation promises and what the crate does:
for example a proof of a false statement that verifies, a proof that reveals more about the
witness than the statement does, a proof that verifies for another statement, context or profile
than its own, a result that differs from the test vectors of FAEST, a branch or memory address of
the prover that depends on the witness where the documentation says none does, or a secret left
in memory that the documentation says is wiped.

## Supported versions

Fixes go into a new release of the latest minor version.
