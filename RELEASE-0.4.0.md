## Release review and CBOM follow-up

Compare registry metadata before updating a dependency. For example, run

```sh
palanit supply PyPI palanit-core 0.4.0 --previous 0.3.0 --expect-github stasxr/palanit-core
```

Review dependency changes and publisher information alongside advisory results. PyPI provenance is sampled from an individual distribution. This comparison does not verify signatures or establish the safety of a package. Missing metadata means the publisher could not be confirmed.

CBOM comparisons now include a work queue with component references and suggested follow-up actions.
