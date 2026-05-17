# ZTA Convergence

This repository packages the public-facing pieces needed to enrich Zero Trust assessment findings with DoD Zero Trust capability IDs.

The expected report sources are:

- PingCastle reports generated from https://www.pingcastle.com
- Microsoft Zero Trust Assessment outputs from https://github.com/microsoft/zerotrustassessment/tree/main/src/powershell
- ScubaGear outputs from https://github.com/cisagov/ScubaGear

It is intentionally scoped to the reusable workflow assets:

- `post-process-crosswalk-findings.mjs` for report enrichment.
- `data/crosswalk.json` as the canonical merged mapping file.
- `data/dod_zta.csv` as the DoD capability and activity reference.
- `docs/` for methodology, operating model, and usage notes.
- `examples/` for copy-pasteable invocation examples.

Generated outputs and internal result artifacts are excluded from the public layout.

## Prerequisites

- Node.js 18 or later.
- No package install is required for the post-processor; it uses Node core libraries only.
- Run commands from the `zta-convergence` repository root or adjust paths to match the script location.

## Quick Start

Run the post-processor against a report HTML file and let it write a normalized JSON summary next to the input:

```bash
node post-process-crosswalk-findings.mjs \
  --input /path/to/report.html \
  --failed-only
```

The script defaults to `data/crosswalk.json`, so you only need `--crosswalk` when testing an alternate mapping file.

If `--output` is omitted, the script writes `<input>.combined-zta-enriched.json` next to the input file.

For ScubaGear specifically, run post-processing from a folder that contains the top-level summary HTML and all linked individual service HTML files. Do not run against only the top-level summary HTML by itself.

The top-level ScubaGear summary file is often named `SCuBA M365 Secure Configuration Baseline Reports.html`.

### Common Options

- `--crosswalk <path>` to use a different crosswalk file.
- `--source auto|msZeroTrust|scubaGear|pingCastle` to force the parser.
- `--failed-only` to keep the output focused on failed findings.

### Common Flags (Original Layout Wording)

- `--failed-only` - include only failed findings.
- `--source auto|msZeroTrust|scubaGear|pingCastle` - force the parser when auto-detection is not enough.

### Source-Specific Input Guidance

- PingCastle: provide the PingCastle report HTML exported from the PingCastle workflow.
- Microsoft Zero Trust Assessment: provide the report HTML produced by the PowerShell module.
- ScubaGear: provide a path inside a complete ScubaGear output folder so linked files like `AADReport.html`, `EXOReport.html`, `DefenderReport.html`, `PowerPlatformReport.html`, `SharePointReport.html`, and `TeamsReport.html` can be resolved.

### Example Commands

```bash
# MSZT report
node post-process-crosswalk-findings.mjs \
  --input /path/to/ZeroTrustAssessmentReport.html \
  --crosswalk data/crosswalk.json \
  --failed-only

# ScubaGear summary report (run against the folder that contains all linked HTML files)
node post-process-crosswalk-findings.mjs \
  --input /path/to/scubagear-output/ \
  --crosswalk data/crosswalk.json \
  --failed-only

# PingCastle report
node post-process-crosswalk-findings.mjs \
  --input /path/to/pingcastle-report.html \
  --crosswalk data/crosswalk.json \
  --failed-only
```

## Repository Layout

- `post-process-crosswalk-findings.mjs` - Main post-processing script.
- `data/crosswalk.json` - Merged crosswalk used to map findings to `ztaCapabilityId` values.
- `data/dod_zta.csv` - DoD ZTA capability and activity reference data.
- `docs/methodology.md` - Background on the mapping approach.
- `docs/operating-model.md` - How the repo is meant to be used.
- `examples/README.md` - Folder-level usage examples.

## What To Read First

1. Start with [docs/methodology.md](docs/methodology.md).
2. Review [docs/operating-model.md](docs/operating-model.md) for the intended workflow.
3. Use [examples/README.md](examples/README.md) to run the script.

## Notes

- Source report HTML files are not committed here; bring your own input files.
- The repository does not include `results/` outputs.
- The public surface is meant to stay small and reusable.
