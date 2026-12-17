CSAR examples
=============

Each directory is the content of a CSAR (TOSCA 1.3 chapter 6). `TestCSAR` zips them at runtime.

* `valid`: must compile with no problems
* `malformed-version`: TOSCA.meta is not YAML, so a quoted version is malformed
* `missing-created-by`: `Created-By` is a required block_0 keyname
* `missing-entry`: `Entry-Definitions` must point to a file in the archive
* `multiple-problems`: problems in TOSCA.meta, in reading and in normalization are all reported in one run
* `root-relative-artifact`: artifact paths are relative to the declaring document (§3.6.8.2), not to the CSAR root

Note that `TOSCA-Meta-File-Version: 1.0` is accepted: TOSCA 1.3 §6.2 asks for 1.1, but ETSI GS NFV-SOL 004
keeps 1.0 for compatibility.
