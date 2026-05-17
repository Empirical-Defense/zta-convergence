# Examples

This folder contains short, copy-pasteable command examples for the post-processing workflow.

Start with the root README for command patterns and expected output shape.

Typical usage from the repository root looks like this:

```bash
node post-process-crosswalk-findings.mjs --input /path/to/report.html --failed-only
```

If you are testing a different mapping file, point `--crosswalk` at the alternate JSON file.
