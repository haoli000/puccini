Invalid examples
================

Each file breaks rules from the
[TOSCA Simple Profile in YAML v1.3](https://docs.oasis-open.org/tosca/TOSCA-Simple-Profile-YAML/v1.3/TOSCA-Simple-Profile-YAML-v1.3.html)
and must fail. `TestInvalid` checks that every expected problem is reported.

Puccini stops after the first phase (read, render, normalize, coerce) that has problems, so violations
found in different phases are in separate files.
