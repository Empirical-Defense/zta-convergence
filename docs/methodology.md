# Methodology

This repository maps findings from Zero Trust assessment reports into a shared DoD Zero Trust capability model.

The workflow is deliberately simple:

1. Load a report HTML file from one of the supported tool families.
2. Extract findings and normalize the evidence text.
3. Match each finding against the curated crosswalk.
4. Emit enriched JSON that keeps the original evidence alongside `ztaCapabilityId` values.

The crosswalk is designed to preserve analyst judgment. Identifier matches are preferred, then normalized titles, and unmapped findings are left visible so they can be reviewed instead of hidden.

## Scope

The public repo keeps only the reusable mapping assets and the code needed to process reports.

It does not include:

- raw scanner output,
- generated post-processing results,
- blog drafts or internal commentary,
- or any environment-specific artifacts.

## Data Sources

- `data/crosswalk.json` is the merged mapping file consumed by the post-processor.
- `data/dod_zta.csv` is the human-readable DoD capability reference.

These files are treated as the public reference set for the repo.