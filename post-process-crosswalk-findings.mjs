#!/usr/bin/env node

import fs from 'node:fs/promises';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const defaultCrosswalkPath = path.resolve(scriptDir, 'data/crosswalk.json');

main().catch(error => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});

async function main() {
  const args = parseArgs(process.argv.slice(2));

  if (!args.inputPath) {
    throw new Error(
      'Usage: node post-process-crosswalk-findings.mjs --input <report.html> [--output <enriched.json>] [--crosswalk <data/crosswalk.json>] [--source <auto|msZeroTrust|scubaGear|pingCastle>] [--failed-only]'
    );
  }

  const inputPath = path.resolve(args.inputPath);
  const outputPath = path.resolve(args.outputPath || buildDefaultOutputPath(inputPath));
  const crosswalkPath = path.resolve(args.crosswalkPath || defaultCrosswalkPath);

  const [inputBuffer, crosswalkBuffer] = await Promise.all([
    fs.readFile(inputPath),
    fs.readFile(crosswalkPath),
  ]);

  const inputText = decodeTextBuffer(inputBuffer);
  const crosswalkText = decodeTextBuffer(crosswalkBuffer);

  const crosswalk = parseJson(crosswalkText, `crosswalk file ${crosswalkPath}`);
  const requestedSource = normalizeSource(args.source);
  const detected = requestedSource === 'auto' ? detectInputSource(inputText, inputPath) : requestedSource;

  const extracted = await extractFindings(inputText, inputPath, detected, args.failedOnly);
  const index = buildCrosswalkIndex(crosswalk);
  const matched = extracted.findings.map(finding => enrichFinding(finding, index));

  const output = {
    generatedAt: new Date().toISOString(),
    inputPath,
    crosswalkPath,
    source: extracted.source,
    totalFindings: matched.length,
    mappedFindings: matched.filter(entry => Boolean(entry.ztaCapabilityId)).length,
    unmappedFindings: matched.filter(entry => !entry.ztaCapabilityId).length,
    findings: matched,
  };

  await fs.writeFile(outputPath, `${JSON.stringify(output, null, 2)}\n`, 'utf8');

  console.log(`Wrote ${outputPath}`);
  console.log(`Detected source: ${output.source}`);
  console.log(`Mapped ${output.mappedFindings}/${output.totalFindings} finding(s)`);

  if (output.unmappedFindings > 0) {
    console.log('Unmapped finding identifiers:');
    for (const entry of output.findings.filter(item => !item.ztaCapabilityId)) {
      const id = entry.finding.testId || entry.finding.ruleId || '(no id)';
      console.log(`- ${id} | ${entry.finding.title}`);
    }
  }
}

function parseArgs(argv) {
  const args = {
    inputPath: '',
    outputPath: '',
    crosswalkPath: '',
    source: 'auto',
    failedOnly: false,
  };

  const positionals = [];

  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];

    if (token === '--input') {
      args.inputPath = argv[++index] || '';
      continue;
    }

    if (token === '--output') {
      args.outputPath = argv[++index] || '';
      continue;
    }

    if (token === '--crosswalk') {
      args.crosswalkPath = argv[++index] || '';
      continue;
    }

    if (token === '--source') {
      args.source = argv[++index] || 'auto';
      continue;
    }

    if (token === '--failed-only') {
      args.failedOnly = true;
      continue;
    }

    if (token.startsWith('--')) {
      throw new Error(`Unknown argument: ${token}`);
    }

    positionals.push(token);
  }

  if (!args.inputPath) {
    args.inputPath = positionals[0] || '';
  }

  if (!args.outputPath) {
    args.outputPath = positionals[1] || '';
  }

  return args;
}

function normalizeSource(raw) {
  const source = String(raw || 'auto').trim();
  if (!source || source.toLowerCase() === 'auto') {
    return 'auto';
  }

  if (source === 'msZeroTrust' || source === 'scubaGear' || source === 'pingCastle') {
    return source;
  }

  throw new Error(`Unsupported source value: ${source}`);
}

function buildDefaultOutputPath(inputPath) {
  const parsed = path.parse(inputPath);
  return path.join(parsed.dir, `${parsed.name}.combined-zta-enriched.json`);
}

function parseJson(text, label) {
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new Error(`Invalid JSON in ${label}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function decodeTextBuffer(buffer) {
  if (!buffer || buffer.length === 0) {
    return '';
  }

  // UTF-16 LE BOM
  if (buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xfe) {
    return buffer.toString('utf16le', 2);
  }

  // UTF-16 BE BOM (convert to LE bytes)
  if (buffer.length >= 2 && buffer[0] === 0xfe && buffer[1] === 0xff) {
    const swapped = Buffer.allocUnsafe(buffer.length - 2);
    for (let index = 2; index + 1 < buffer.length; index += 2) {
      swapped[index - 2] = buffer[index + 1];
      swapped[index - 1] = buffer[index];
    }
    return swapped.toString('utf16le');
  }

  // Heuristic: frequent null bytes near the start usually means UTF-16 LE text.
  const sampleLength = Math.min(buffer.length, 96);
  let nullCount = 0;
  for (let index = 0; index < sampleLength; index += 1) {
    if (buffer[index] === 0x00) {
      nullCount += 1;
    }
  }

  if (nullCount > 6) {
    const utf16 = buffer.toString('utf16le');
    return utf16.charCodeAt(0) === 0xfeff ? utf16.slice(1) : utf16;
  }

  const utf8 = buffer.toString('utf8');
  return utf8.charCodeAt(0) === 0xfeff ? utf8.slice(1) : utf8;
}

function detectInputSource(text, inputPath) {
  const lower = text.toLowerCase();
  const name = path.basename(inputPath).toLowerCase();

  if (lower.includes('reportdata=') && lower.includes('react_lazy_type')) {
    return 'msZeroTrust';
  }

  if (lower.includes("control id") && lower.includes("class='policy-data'")) {
    return 'scubaGear';
  }

  if (lower.includes('scuba m365 secure configuration baseline reports') || lower.includes('class="individual_reports"')) {
    return 'scubaGear';
  }

  if (lower.includes('pingcastle') || /\b[A-Z]-[A-Za-z0-9-]{2,}\b/.test(text)) {
    return 'pingCastle';
  }

  if (name.includes('aadreport') || name.includes('exo') || name.includes('teamsreport')) {
    return 'scubaGear';
  }

  if (name.includes('pingcastle') || name.includes('healthcheck')) {
    return 'pingCastle';
  }

  throw new Error('Could not auto-detect report source. Use --source msZeroTrust|scubaGear|pingCastle.');
}

async function extractFindings(inputText, inputPath, source, failedOnly) {
  if (source === 'msZeroTrust') {
    return { source, findings: extractMsZeroTrustFindings(inputText, failedOnly) };
  }

  if (source === 'scubaGear') {
    return { source, findings: await extractScubaGearFindings(inputText, inputPath, failedOnly) };
  }

  if (source === 'pingCastle') {
    return { source, findings: extractPingCastleFindings(inputText, failedOnly) };
  }

  throw new Error(`Unsupported source: ${source} for input ${inputPath}`);
}

function extractMsZeroTrustFindings(html, failedOnly) {
  const reportData = parseMsReportData(html);
  const tests = Array.isArray(reportData?.Tests) ? reportData.Tests : [];

  return tests
    .map(test => {
      const skipped = Boolean(firstValue(test, ['TestSkipped', 'Skipped']));
      const status = normalizeText(firstValue(test, ['TestStatus', 'Status', 'Result']));
      const passLike = /^pass(ed)?$|^success$/i.test(status);

      if (skipped) {
        return null;
      }

      if (failedOnly && passLike) {
        return null;
      }

      return {
        source: 'msZeroTrust',
        matchBy: {
          testId: normalizeText(firstValue(test, ['TestId', 'Id'])),
          title: normalizeText(firstValue(test, ['TestTitle', 'Title', 'Name'])),
        },
        finding: {
          testId: normalizeText(firstValue(test, ['TestId', 'Id'])),
          title: normalizeText(firstValue(test, ['TestTitle', 'Title', 'Name'])),
          result: status,
          details: normalizeText(firstValue(test, ['TestResult', 'ResultDetails', 'CurrentState', 'TestDescription'])),
        },
      };
    })
    .filter(Boolean);
}

function parseMsReportData(html) {
  const startMarker = 'reportData=';
  const endMarker = ';var REACT_LAZY_TYPE=';
  const startIndex = html.indexOf(startMarker);
  const endIndex = html.indexOf(endMarker, startIndex + startMarker.length);

  if (startIndex === -1 || endIndex === -1) {
    throw new Error('Could not find embedded reportData payload in MS Zero Trust HTML report.');
  }

  const literal = html.slice(startIndex + startMarker.length, endIndex);
  return vm.runInNewContext(`(${literal})`, Object.create(null));
}

async function extractScubaGearFindings(html, inputPath, failedOnly) {
  const inlineFindings = extractScubaGearFindingsFromHtml(html, failedOnly);
  if (inlineFindings.length > 0) {
    return inlineFindings;
  }

  const linkedReports = extractScubaLinkedReportPaths(html);
  if (linkedReports.length === 0) {
    throw new Error('No ScubaGear policy rows were found in the provided HTML report.');
  }

  const inputDir = path.dirname(inputPath);
  const findings = [];

  for (const linkPath of linkedReports) {
    const resolvedPath = await resolveScubaLinkedPath(inputDir, linkPath);
    if (!resolvedPath) {
      continue;
    }

    let reportBuffer;
    try {
      reportBuffer = await fs.readFile(resolvedPath);
    } catch {
      continue;
    }

    const reportText = decodeTextBuffer(reportBuffer);
    findings.push(...extractScubaGearFindingsFromHtml(reportText, failedOnly));
  }

  if (findings.length === 0) {
    throw new Error(
      'ScubaGear summary report detected, but no policy rows were found in linked individual reports.'
    );
  }

  return dedupeByTestIdAndTitle(findings);
}

async function resolveScubaLinkedPath(inputDir, linkPath) {
  const primary = path.resolve(inputDir, linkPath);
  try {
    await fs.access(primary);
    return primary;
  } catch {
    // Continue to fallbacks.
  }

  const basenameFallback = path.resolve(inputDir, path.basename(linkPath));
  try {
    await fs.access(basenameFallback);
    return basenameFallback;
  } catch {
    return '';
  }
}

function extractScubaGearFindingsFromHtml(html, failedOnly) {
  const findings = [];
  const tableRegex = /<table[^>]*class=['\"][^'\"]*policy-data[^'\"]*['\"][^>]*>([\s\S]*?)<\/table>/gi;

  let tableMatch;
  while ((tableMatch = tableRegex.exec(html))) {
    const tableHtml = tableMatch[1];
    const rows = extractTableRows(tableHtml);
    if (rows.length <= 1) {
      continue;
    }

    for (let index = 1; index < rows.length; index += 1) {
      const cols = extractTableCells(rows[index]);
      if (cols.length < 2) {
        continue;
      }

      const testId = stripHtml(cols[0]);
      const title = stripHtml(cols[1]);
      const result = stripHtml(cols[2] || '');
      const criticality = stripHtml(cols[3] || '');
      const details = stripHtml(cols[4] || '');

      if (!testId || !title) {
        continue;
      }

      if (failedOnly && /^pass(ed)?$/i.test(result)) {
        continue;
      }

      findings.push({
        source: 'scubaGear',
        matchBy: { testId, title },
        finding: {
          testId,
          title,
          result,
          criticality,
          details,
        },
      });
    }
  }

  return findings;
}

function extractScubaLinkedReportPaths(html) {
  const links = [];
  const regex = /<a[^>]*class=['\"][^'\"]*individual_reports[^'\"]*['\"][^>]*href=['\"]([^'\"]+)['\"][^>]*>/gi;
  let match;

  while ((match = regex.exec(html))) {
    const href = normalizeText(match[1]);
    if (!href || !/\.html?(#.*)?$/i.test(href)) {
      continue;
    }

    const noHash = href.split('#')[0];
    if (!/report\.html$/i.test(noHash)) {
      continue;
    }

    links.push(noHash);
  }

  return [...new Set(links)];
}

function extractPingCastleFindings(html, failedOnly) {
  const cardFindings = extractPingCastleRuleCardFindings(html, failedOnly);
  if (cardFindings.length > 0) {
    return dedupeByRuleIdAndTitle(cardFindings);
  }

  const rows = extractTableRows(html);
  const findings = [];

  for (const rowHtml of rows) {
    const cols = extractTableCells(rowHtml).map(stripHtml).filter(Boolean);
    if (cols.length < 2) {
      continue;
    }

    const ruleIdIndex = cols.findIndex(cell => /^[APST]-[A-Za-z0-9-]{2,}$/.test(cell));
    if (ruleIdIndex === -1) {
      continue;
    }

    const ruleId = cols[ruleIdIndex];
    const title = cols[ruleIdIndex + 1] || '';
    const result = cols.find(cell => /^(critical|major|minor|warning|pass|fail|ok|n\/a)$/i.test(cell)) || '';

    if (!title) {
      continue;
    }

    if (failedOnly && /^pass(ed)?$|^ok$/i.test(result)) {
      continue;
    }

    findings.push({
      source: 'pingCastle',
      matchBy: { ruleId, title },
      finding: {
        ruleId,
        title,
        result,
        details: cols.join(' | '),
      },
    });
  }

  if (findings.length === 0) {
    throw new Error(
      'No PingCastle rule rows were found in the provided report. If your report is XML/JSON, convert or add a parser for that format.'
    );
  }

  return dedupeByRuleIdAndTitle(findings);
}

function extractPingCastleRuleCardFindings(html, failedOnly) {
  const findings = [];
  const headerRegex = /id=["']headingrules([APST]-[A-Za-z0-9-]+)["'][\s\S]*?<button[^>]*>([\s\S]*?)<\/button>/gi;

  let match;
  while ((match = headerRegex.exec(html))) {
    const ruleId = normalizeText(match[1]);
    const title = stripHtml(match[2]);
    if (!ruleId || !title) {
      continue;
    }

    const collapseId = `rules${ruleId}`;
    const details = extractPingCastleRuleDetails(html, collapseId);
    const result = '';

    if (failedOnly && /^pass(ed)?$|^ok$/i.test(result)) {
      continue;
    }

    findings.push({
      source: 'pingCastle',
      matchBy: { ruleId, title },
      finding: {
        ruleId,
        title,
        result,
        details,
      },
    });
  }

  return findings;
}

function extractPingCastleRuleDetails(html, collapseId) {
  const escapedId = collapseId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const blockRegex = new RegExp(`id=["']${escapedId}["'][\\s\\S]*?<div class=["']card-body[^"']*["'][^>]*>([\\s\\S]*?)<\\/div>`, 'i');
  const match = blockRegex.exec(html);
  if (!match) {
    return '';
  }

  const text = stripHtml(match[1]);
  return text.length > 1000 ? `${text.slice(0, 1000)}...` : text;
}

function extractTableRows(tableHtml) {
  const rows = [];
  const rowRegex = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
  let match;
  while ((match = rowRegex.exec(tableHtml))) {
    rows.push(match[1]);
  }
  return rows;
}

function extractTableCells(rowHtml) {
  const cells = [];
  const cellRegex = /<t[dh][^>]*>([\s\S]*?)<\/t[dh]>/gi;
  let match;
  while ((match = cellRegex.exec(rowHtml))) {
    cells.push(match[1]);
  }
  return cells;
}

function stripHtml(value) {
  return decodeHtml(String(value || '')
    .replace(/<br\s*\/?\s*>/gi, '\n')
    .replace(/<[^>]*>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim());
}

function decodeHtml(value) {
  return value
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>');
}

function buildCrosswalkIndex(crosswalk) {
  const result = {
    msZeroTrust: { byId: new Map(), byTitle: new Map() },
    scubaGear: { byId: new Map(), byTitle: new Map() },
    pingCastle: { byId: new Map(), byTitle: new Map() },
  };

  const groups = Array.isArray(crosswalk?.crosswalks) ? crosswalk.crosswalks : [];

  for (const group of groups) {
    indexSourceEntries(group, 'msZeroTrust', result.msZeroTrust);
    indexSourceEntries(group, 'scubaGear', result.scubaGear);
    indexSourceEntries(group, 'pingCastle', result.pingCastle);
  }

  return result;
}

function indexSourceEntries(group, source, target) {
  const entries = Array.isArray(group?.[source]) ? group[source] : [];
  for (const entry of entries) {
    const title = normalizeSearchText(entry?.match?.title || '');
    const ztaCapabilityId = normalizeText(entry?.ztaCapabilityId || group?.ztaCapabilityId || '');
    if (!ztaCapabilityId) {
      continue;
    }

    const id = source === 'pingCastle'
      ? normalizeText(entry?.match?.ruleId || '')
      : normalizeText(entry?.match?.testId || '');

    if (id) {
      target.byId.set(id, {
        ztaCapabilityId,
        groupZtaCapabilityId: normalizeText(group?.ztaCapabilityId || ''),
        rationale: normalizeText(entry?.rationale || ''),
        matchedBy: 'id',
      });
    }

    if (title) {
      target.byTitle.set(title, {
        ztaCapabilityId,
        groupZtaCapabilityId: normalizeText(group?.ztaCapabilityId || ''),
        rationale: normalizeText(entry?.rationale || ''),
        matchedBy: 'title',
      });
    }
  }
}

function enrichFinding(entry, index) {
  const sourceIndex = index[entry.source];

  const id = entry.source === 'pingCastle'
    ? normalizeText(entry.matchBy.ruleId || '')
    : normalizeText(entry.matchBy.testId || '');

  const title = normalizeSearchText(entry.matchBy.title || '');

  let mapping = null;
  if (id && sourceIndex.byId.has(id)) {
    mapping = sourceIndex.byId.get(id);
  } else if (title && sourceIndex.byTitle.has(title)) {
    mapping = sourceIndex.byTitle.get(title);
  }

  return {
    source: entry.source,
    finding: entry.finding,
    ztaCapabilityId: mapping?.ztaCapabilityId || '',
    groupZtaCapabilityId: mapping?.groupZtaCapabilityId || '',
    mappingMatchedBy: mapping?.matchedBy || '',
    mappingRationale: mapping?.rationale || '',
  };
}

function dedupeByRuleIdAndTitle(entries) {
  const seen = new Set();
  const unique = [];

  for (const entry of entries) {
    const key = `${entry.finding.ruleId || ''}::${normalizeSearchText(entry.finding.title || '')}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    unique.push(entry);
  }

  return unique;
}

function dedupeByTestIdAndTitle(entries) {
  const seen = new Set();
  const unique = [];

  for (const entry of entries) {
    const key = `${entry.finding.testId || ''}::${normalizeSearchText(entry.finding.title || '')}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    unique.push(entry);
  }

  return unique;
}

function normalizeSearchText(value) {
  return normalizeText(value)
    .toLowerCase()
    .replace(/&/g, ' and ')
    .replace(/[^a-z0-9]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function normalizeText(value) {
  if (value === null || value === undefined) {
    return '';
  }

  return String(value)
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .trim();
}

function firstValue(source, keys) {
  for (const key of keys) {
    if (!Object.prototype.hasOwnProperty.call(source, key)) {
      continue;
    }

    const value = source[key];
    if (value === null || value === undefined) {
      continue;
    }

    if (typeof value === 'string' && value.trim() === '') {
      continue;
    }

    return value;
  }

  return '';
}
