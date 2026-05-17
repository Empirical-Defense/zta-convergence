# Operating Model

The repo is meant to be used as a small, repeatable analysis layer.

## Inputs

- A report HTML file exported from Microsoft Zero Trust Assessment, ScubaGear, or PingCastle.
- The canonical crosswalk in `data/crosswalk.json`.

Reference sources:

- PingCastle: https://www.pingcastle.com
- Microsoft Zero Trust Assessment PowerShell: https://github.com/microsoft/zerotrustassessment/tree/main/src/powershell
- ScubaGear: https://github.com/cisagov/ScubaGear

## Outputs

- A JSON file named like `<report>.combined-zta-enriched.json`.
- A summary in the console showing how many findings were mapped versus unmapped.

## Recommended Flow

1. Put the source report somewhere accessible.
2. For ScubaGear, place the full output folder (summary plus all linked individual HTML files) in one location before processing.
3. Run `node post-process-crosswalk-findings.mjs --input <report.html>`.
4. Inspect the output JSON and review any unmapped findings.
5. If you are refining mappings, update the crosswalk and rerun the same report.

## Public Repo Convention

Keep the repository focused on the reusable pieces only.

- `data/` holds reference data.
- `docs/` explains how the mapping works.
- `examples/` shows how to invoke the script.
- Generated report artifacts stay out of version control.