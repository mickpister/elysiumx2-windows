import { catalogSummary } from "./catalog.js";
import { compressShards, reverseRewrite } from "./capstone.js";
import { describeModel, integrate } from "./engine/integrate.js";
import { checkPremise } from "./protocol/premise.js";
import { extractParameters, relevantFields, topicOf } from "./protocol/parameters.js";
import { decide, guidance } from "./protocol/decide.js";
import { checkConstraints } from "./protocol/constraints.js";
import {
  asksBest,
  coverage,
  evaluateEvidence,
  evidenceRelations,
  normalizeEvidence,
  optionsFromQuestion,
  scoreEvidence,
  timeOptionsFromEvidence,
  timeStance,
} from "./protocol/evidence.js";
import { expandFacts, loadFacts, type CapabilityFact } from "./protocol/facts.js";
import {
  crossComparativeScore,
  getCorrelationLedger,
  ledgerForDir,
  type CorrelationLookup,
} from "./search/metadata-correlation.js";
import { reciprocalRankFusion } from "./search/semantic.js";
import { crawlSeeds, defaultFetcher, parseGopherMenu, parseRssOrAtom, parseRobots, type Fetcher } from "./search/crawler.js";
import type { LiveScourReport } from "./search/live.js";
import { buildQueryAwareSnippet, canonicalizeUrl, crawlOrganicWeb, getOrganicIndex, getRankingLedger, normalizeTitleForDedup, organicDocsToCorpusDocs, sanitizeCrawlUrl, type OrganicCrawlReport, type OrganicDocument, type OrganicGopherFetcher, type OrganicHttpsFetcher, type OrganicIndex, type RankingLedger } from "./search/organic.js";
import type { DnsEngine } from "./dns/engine.js";
import { LocalSearchEngine } from "./search/engine.js";
import type { SearchHit } from "./search/types.js";
import type { EvidenceItem } from "./engine/types.js";
import { factsFromCorpus, loadSeeds, runMaintenance, type MaintenanceReport } from "./maintenance.js";
import { beginTrace, endTrace, mark, skip, traceCoverage, type TraceEntry } from "./trace.js";

export interface SearchRequest {
  inquiry: string;
  context?: string;
  candidates?: string[];
  depth?: number;
  evidence?: unknown;
  limit?: number;
}

export interface RankedOrganicCard {
  id: string;
  title: string;
  url: string;
  snippet: string;
  protocol: "https" | "gopher";
  source: string;
  field: string;
  shard: string;
  scores: { bm25: number; semantic: number; hybrid: number; authority: number; mesh: number; capstone: number };
}

export interface SearchResult {
  product: string;
  architecture: string;
  inquiry: string;
  premise: Record<string, unknown>;
  parameters: Record<string, unknown>;
  fields: unknown;
  search_plan: unknown;
  gopher_path: string | null;
  query_expansion: unknown;
  results: unknown;
  second_pass: { query: string | null; reasons: string[]; results: unknown };
  five_stage: Record<string, unknown>;
  decision: Record<string, unknown>;
  evidence_ranked: unknown;
  evidence_relations: unknown;
  authority: unknown;
  shard_compression: unknown;
  guidance: string[];
  catalog: ReturnType<typeof catalogSummary>;
  trace: TraceEntry[];
  trace_coverage: ReturnType<typeof traceCoverage>;
  ranked_organic: RankedOrganicCard[];
  organic?: OrganicCrawlReport | null;
  live?: LiveScourReport | null;
}

let sharedSearch: LocalSearchEngine | null = null;
let lastResult: SearchResult | null = null;
let lastMaintenance: MaintenanceReport | null = null;

export function getSearchEngine(): LocalSearchEngine {
  if (!sharedSearch) sharedSearch = LocalSearchEngine.loadDefault();
  return sharedSearch;
}

export function lastSearchResult(): SearchResult | null {
  return lastResult;
}

export function lastMaintenanceReport(): MaintenanceReport | null {
  return lastMaintenance;
}

export function planSearch(inquiry: string, context = "", candidates: string[] = []) {
  const premise = checkPremise(inquiry, context);
  const params = extractParameters(inquiry, context);
  const fields = relevantFields(inquiry, context);
  const topic = topicOf(inquiry);
  const search = getSearchEngine();
  const route = search.gopher.route(inquiry);
  const plan = fields.map((f) => ({
    field: f.field,
    relevance: f.relevance,
    queries: [`${topic} ${f.field}`, `${topic} specification ${f.field}`],
  }));
  return {
    premise,
    parameters: params,
    fields,
    gopher_path: route?.path || null,
    search_plan: premise.status === "premise_fails" ? [] : plan,
    autocomplete: search.autocomplete(inquiry),
    candidates,
  };
}

function hitsToEvidence(hits: SearchHit[]): EvidenceItem[] {
  return hits.map((h, i) => ({
    id: `V${String(i + 1).padStart(2, "0")}`,
    text: `${h.title}. ${h.snippet}`,
    field: h.field,
    source: h.source || h.url,
    kind: "report",
    supports: [],
    contradicts: [],
    date: "",
  }));
}

let activeCorrelationLookup: CorrelationLookup | null | undefined = undefined;

export function runSearch(req: SearchRequest): SearchResult {
  beginTrace();
  mark("M", `orchestrator started for: ${req.inquiry}`);
  const inquiry = req.inquiry;
  const context = req.context || "";
  const candidates = req.candidates || [];
  const depth = req.depth ?? 2;
  const search = getSearchEngine();

  mark("S1", "Perceive");
  const premise = checkPremise(inquiry, context, search.factStore || loadFacts());
  mark("10", `premise status ${String(premise.status)}`);
  const params = extractParameters(inquiry, context);
  mark("6", `parameters question_type ${String(params.question_type)}`);
  const expansion = search.autocomplete(inquiry);
  const expanded = search.expandQuery(inquiry);

  if (premise.status === "premise_fails" || premise.status === "capability_ruled_out") {
    mark("46", "premise gate short-circuit with zero options");
    const five = integrate(inquiry, context, candidates, depth, 8, []);
    const decision = decide(inquiry, context, candidates, premise, params, [], five.quantum_like as Record<string, unknown>);
    mark("S5", "Reflect abstained");
    mark("45", "missing-information audit empty because premise failed");
    skipRemaining("premise short-circuit");
    const result = assemble({
      inquiry,
      premise,
      params,
      fields: [],
      plan: [],
      expansion,
      firstHits: [],
      secondHits: [],
      rankedOrganic: [],
      five,
      decision,
      rewrite: { needed: false, reasons: ["premise failed"], query: null, terms: [] },
      gopherPath: null,
      shardCompression: null,
      authority: null,
    });
    lastResult = result;
    return result;
  }

  mark("S2", "Integrate");
  const fields = relevantFields(inquiry, context);
  mark("12", `routed to ${fields.map((f) => f.field).join(", ")}`);
  const planned = planSearch(inquiry, context, candidates);
  mark("13", `search plan has ${(planned.search_plan as unknown[]).length} field queries`);
  search.expireStale();
  const hitLimit = Math.max(req.limit || 250, 50);
  const shardSearch = search.searchShards(expanded, hitLimit);
  const firstHits = shardSearch.hits;
  const supplied = normalizeEvidence(req.evidence);
  mark("14", `normalized ${supplied.length} supplied evidence items and ${firstHits.length} local hits`);
  mark("18", `coverage of top hit ${firstHits[0] ? coverage(inquiry, firstHits[0].snippet).toFixed(3) : "0"}`);
  let evidence = supplied.length ? supplied : hitsToEvidence(firstHits);
  let five = integrate(inquiry, context, candidates, depth, 8, evidence);

  mark("S3", "Reason");
  const constraints = (params.constraints as string[]) || [];
  const optionProbe = candidates[0] || inquiry;
  const constraintCheck = checkConstraints(optionProbe, constraints);
  mark("25", `constraint check satisfies=${constraintCheck.satisfies}`);
  const graph = search.citationGraph();
  const authority = {
    scores: Object.fromEntries(graph.scores()),
    edges: graph.edges.length,
    provenance: firstHits.map((h) => graph.provenance(h.id)),
  };
  mark("33", `citation graph edges ${graph.edges.length}`);

  const shardCompression = compressShards(shardSearch.shards);
  mark("S4", "Generate");
  const named = optionsFromQuestion(inquiry);
  mark("34", `question options: ${named.join(" | ") || "none"}`);
  const evidenceOptions = evidence.flatMap((e) => [...e.supports, ...e.contradicts]);
  mark("35", `evidence options: ${evidenceOptions.join(" | ") || "none"}`);
  const times = timeOptionsFromEvidence(inquiry, evidence);
  const stance = timeStance(inquiry, evidence);
  mark("37", stance.stance);
  const optionNames = candidates.length ? candidates : named;
  const scored = scoreEvidence(inquiry, params, evidence, optionNames);
  mark("38", `scored ${scored.length} evidence items`);
  const relations = evidenceRelations(scored);
  mark("39", `evidence pairs ${relations.pairs.length}`);
  mark("40", `asks best: ${asksBest(inquiry, params)}`);
  const evaluated = evaluateEvidence(inquiry, params, evidence, optionNames);
  mark("42", `evaluated ${evaluated.ranked.length} evidence rows`);
  const cards = formatCards(firstHits);
  mark("44", `formatted ${cards.length} result cards`);

  let decision = decide(inquiry, context, candidates, premise, params, evidence, five.quantum_like as Record<string, unknown>);
  mark("S5", "Reflect");
  mark("45", `missing: ${((decision.missing as string[]) || []).join("; ") || "none"}`);
  mark("46", "premise held; no abstain");
  mark("49", "telemetry attached to result");

  const rewrite = reverseRewrite(
    inquiry,
    firstHits,
    evidence,
    decision,
    five.quantum_like as Record<string, unknown>,
    planned.gopher_path,
    (five.contradictions as unknown[]) || [],
  );
  let secondHits: SearchHit[] = [];
  if (rewrite.needed && rewrite.query) {
    secondHits = search.search(rewrite.query, hitLimit);
    if (secondHits.length) {
      evidence = dedupeEvidence([...evidence, ...hitsToEvidence(secondHits)]);
      five = integrate(inquiry, context, candidates, depth, 8, evidence);
      decision = decide(inquiry, context, candidates, premise, params, evidence, five.quantum_like as Record<string, unknown>);
    }
  }

  const robots = parseRobots("User-agent: *\nAllow: /\nDisallow: /private\nCrawl-delay: 0\n", "/Standards");
  const feed = parseRssOrAtom(
    "<rss><channel><item><title>Local index</title><link>elysium://gopher</link><description>ElysiumX2 local corpus</description></item></channel></rss>",
    "elysium://gopher",
  );
  const menu = parseGopherMenu("1Standards\tStandards\tlocalhost\t70\r\n", "localhost");
  mark("51", `crawler parsers ready; robots allowed=${robots.allowed}; rss ${feed.length}; gopher ${menu.length}; live fetch runs in runSearchAsync`);
  mark("52", "stale entries expired before retrieval");
  mark("53", `fact store entries ${(search.factStore || loadFacts()).capabilities.length}`);
  mark("54", `feedback events applied: ${search.feedbackLog().length}`);
  mark("55", `shard compression weights ${Object.keys(shardCompression.weights).length}`);

  const fiveCoherence = Number(((five.quantum_like as Record<string, unknown>)?.coherence as number) || 0.5);
  const rankedOrganic = buildRankedOrganic(inquiry, firstHits, secondHits, shardCompression, fiveCoherence, undefined, activeCorrelationLookup);
  const result = assemble({
    inquiry,
    premise,
    params,
    fields,
    plan: planned.search_plan,
    expansion: { ...expansion, expanded_query: expanded },
    firstHits,
    secondHits,
    rankedOrganic,
    five,
    decision,
    rewrite,
    gopherPath: planned.gopher_path,
    shardCompression,
    authority,
  });
  lastResult = result;
  return result;
}

export async function runSearchAsync(
  req: SearchRequest,
  opts: {
    fetcher?: Fetcher;
    organicFetcher?: OrganicHttpsFetcher;
    gopherFetcher?: OrganicGopherFetcher;
    index?: OrganicIndex;
    ledger?: RankingLedger;
    online?: boolean;
    deepCrawl?: boolean;
    privateMode?: boolean;
    dns?: DnsEngine;
  } = {},
): Promise<SearchResult> {
  const engine = getSearchEngine();
  const online = opts.online === true;
  const privateMode = opts.privateMode === true;
  const index = opts.index || getOrganicIndex();
  const ledger = opts.ledger || getRankingLedger();
  const correlationLedger = ledgerForDir(index.dir);
  let organic: OrganicCrawlReport | null = null;
  if (online) {
    try {
      organic = await crawlOrganicWeb(req.inquiry, {
        dns: opts.dns,
        fetcher: opts.organicFetcher,
        gopherFetcher: opts.gopherFetcher,
        index,
        deepCrawl: opts.deepCrawl,
        privateMode,
      });
      const allOrganic = privateMode ? [...index.getAll(), ...(organic?.documents || [])] : index.getAll();
      if (allOrganic.length) engine.refresh(organicDocsToCorpusDocs(allOrganic));
    } catch {
      /* organic endpoints can fail independently; local 1+5+55+2 scoring still runs */
    }
    const urlMatch = req.inquiry.match(/https?:\/\/\S+|gopher:\/\/\S+/i);
    if (urlMatch) {
      try {
        const docs = await crawlSeeds([{ url: urlMatch[0], field: "web", path: "Crawl/Direct" }], opts.fetcher || defaultFetcher);
        if (docs.length) engine.refresh(docs);
      } catch {
        /* local corpus remains searchable */
      }
    }
  } else {
    const existing = index.getAll();
    if (existing.length) engine.refresh(organicDocsToCorpusDocs(existing));
    parseRobots("User-agent: *\nDisallow: /private\n", "/public");
    parseRssOrAtom("<rss><channel><item><title>Local</title><link>elysium://local</link><description>index</description></item></channel></rss>", "elysium://local");
    parseGopherMenu("1Standards\t/Standards\tlocalhost\t70\r\n", "localhost");
  }
  if (!privateMode && req.inquiry.trim()) {
    try {
      correlationLedger.recordQuery(req.inquiry, { privateMode });
    } catch {
      /* predictive history is best-effort */
    }
  }
  let result: SearchResult;
  try {
    activeCorrelationLookup = correlationLedger.lookup(req.inquiry);
    result = runSearch({ ...req, limit: Math.max(req.limit || 250, 50) });
  } finally {
    activeCorrelationLookup = undefined;
  }
  if (!privateMode && result.ranked_organic.length > 0) {
    ledger.recordBatch(
      result.ranked_organic.slice(0, 20).map((c) => ({
        url: c.url,
        quality: Math.min(1, Math.max(0.15, c.scores.hybrid * 0.7 + c.scores.authority * 0.3)),
      })),
      { privateMode },
    );
  }
  result.organic = organic;
  result.live = organic
    ? {
        query: organic.query,
        hits: result.ranked_organic.map((c) => ({ title: c.title, url: c.url, snippet: c.snippet, source: c.source })),
        sources: organic.sources.map((s) => ({ name: s.name, ok: s.ok, status: s.status, ms: s.ms, count: s.count, error: s.error })),
        dns: organic.dns,
        elapsedMs: organic.elapsedMs,
      }
    : null;
  lastResult = result;
  return result;
}

export async function maintainIndex(opts: { fetcher?: Fetcher; online?: boolean } = {}): Promise<MaintenanceReport> {
  lastMaintenance = await runMaintenance(getSearchEngine(), opts);
  return lastMaintenance;
}

export function recordResultFeedback(
  query: string,
  documentId: string,
  useful: boolean,
  opts: { url?: string; privateMode?: boolean } = {},
): void {
  if (opts.privateMode) return;
  getSearchEngine().recordFeedback({ query, document_id: documentId, useful });
  if (opts.url) {
    getRankingLedger().recordObservation(opts.url, useful ? 0.92 : 0.25, useful, { privateMode: false });
  }
}

function skipRemaining(reason: string): void {
  for (const id of ["11", "12", "13", "14", "18", "22", "25", "33", "34", "35", "37", "38", "39", "40", "42", "44", "51", "52", "53", "54", "55", "57", "S2", "S3", "S4"]) {
    skip(id, reason);
  }
}

function dedupeEvidence(items: EvidenceItem[]): EvidenceItem[] {
  const seen = new Set<string>();
  const out: EvidenceItem[] = [];
  for (const item of items) {
    const key = item.text.slice(0, 80);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ...item, id: `V${String(out.length + 1).padStart(2, "0")}` });
  }
  return out.slice(0, 16);
}

function assemble(input: {
  inquiry: string;
  premise: Record<string, unknown>;
  params: Record<string, unknown>;
  fields: unknown;
  plan: unknown;
  expansion: unknown;
  firstHits: SearchHit[];
  secondHits: SearchHit[];
  rankedOrganic: RankedOrganicCard[];
  five: Record<string, unknown>;
  decision: Record<string, unknown>;
  rewrite: { needed: boolean; reasons: string[]; query: string | null; terms: string[] };
  gopherPath: string | null;
  shardCompression: unknown;
  authority: unknown;
}): SearchResult {
  const evidence = normalizeEvidence(
    [...input.firstHits, ...input.secondHits].map((h) => ({ text: `${h.title}. ${h.snippet}`, field: h.field, source: h.source })),
  );
  const scored = scoreEvidence(
    input.inquiry,
    input.params,
    evidence,
    ((input.decision.options as Array<{ option: string }>) || []).map((o) => o.option),
  );
  const trace = endTrace();
  return {
    product: "ElysiumX²",
    architecture: "1 + 5 + 55 + 2",
    inquiry: input.inquiry,
    premise: input.premise,
    parameters: input.params,
    fields: input.fields,
    search_plan: input.plan,
    gopher_path: input.gopherPath,
    query_expansion: input.expansion,
    results: formatCards(input.firstHits),
    ranked_organic: input.rankedOrganic,
    second_pass: { query: input.rewrite.query, reasons: input.rewrite.reasons, results: formatCards(input.secondHits) },
    five_stage: input.five,
    decision: input.decision,
    evidence_ranked: scored,
    evidence_relations: scored.length ? evidenceRelations(scored) : { pairs: [], top_correlations: [], top_disparities: [] },
    authority: input.authority,
    shard_compression: input.shardCompression,
    guidance: guidance(input.decision),
    catalog: catalogSummary(),
    trace,
    trace_coverage: traceCoverage(trace),
  };
}

export function formatCards(hits: SearchHit[]) {
  return hits.map((h) => ({
    id: h.id,
    title: h.title,
    path: h.path,
    url: h.url,
    snippet: h.snippet,
    scores: { bm25: h.bm25, semantic: h.semantic, hybrid: h.hybrid, authority: h.authority },
    shard: h.shard,
    field: h.field,
    feedback: {
      useful: `elysium://feedback?q=${encodeURIComponent(h.title)}&id=${encodeURIComponent(h.id)}&useful=1`,
      unused: `elysium://feedback?q=${encodeURIComponent(h.title)}&id=${encodeURIComponent(h.id)}&useful=0`,
    },
  }));
}

export function describeElysium() {
  const model = describeModel();
  const last = lastResult;
  return {
    ...model,
    catalog: catalogSummary(),
    last_trace: last?.trace || [],
    last_inquiry: last?.inquiry || null,
    maintenance: lastMaintenance,
    dns_note:
      "Public DNS resolvers resolve domain names to IP addresses and may filter ad or tracker domains. Live web search uses those lookups while the 1+5+55+2 engine scores the fetched results.",
  };
}

export function expandCapabilityFacts(facts: CapabilityFact[]) {
  return expandFacts(loadFacts(), facts);
}

export { checkPremise, extractParameters, integrate, describeModel, factsFromCorpus };

function computeProximityBonus(textLower: string, qTokens: string[]): number {
  if (qTokens.length < 2) return 1.0;
  const words = textLower.replace(/[^a-z0-9\s]/g, " ").split(/\s+/).filter(Boolean);
  const positions: number[][] = qTokens.map(() => []);
  for (let i = 0; i < words.length; i++) {
    for (let t = 0; t < qTokens.length; t++) {
      if (words[i] === qTokens[t] || words[i].startsWith(qTokens[t])) {
        positions[t].push(i);
      }
    }
  }
  const present = positions.filter((p) => p.length > 0);
  if (present.length < 2) return 1.0;
  let minSpan = Infinity;
  for (const p0 of present[0].slice(0, 6)) {
    let spanMax = p0;
    let spanMin = p0;
    for (let k = 1; k < present.length; k++) {
      let best = present[k][0];
      let bestDist = Math.abs(best - p0);
      for (const pk of present[k].slice(0, 6)) {
        const d = Math.abs(pk - p0);
        if (d < bestDist) { bestDist = d; best = pk; }
      }
      if (best > spanMax) spanMax = best;
      if (best < spanMin) spanMin = best;
    }
    const span = spanMax - spanMin;
    if (span < minSpan) minSpan = span;
  }
  if (minSpan <= qTokens.length + 1) return 1.18;
  if (minSpan <= qTokens.length + 5) return 1.1;
  return 1.0;
}

function computeSpamAndThinFactor(title: string, snippet: string): number {
  const cleanSnippet = snippet.trim();
  let factor = 1.0;
  // Thin content demotion (#27)
  if (cleanSnippet.length < 40) factor *= 0.72;
  // Keyword stuffing / shouting / spammy doorway demotion (#27)
  const letters = title.replace(/[^a-zA-Z]/g, "");
  const uppers = title.replace(/[^A-Z]/g, "");
  if (letters.length >= 12 && uppers.length / letters.length > 0.65) factor *= 0.7;
  if (/[!?]{3,}/.test(title) || /\b(click here|buy now|free money fast|guaranteed cash)\b/i.test(title + " " + cleanSnippet)) {
    factor *= 0.65;
  }
  const words = (title + " " + cleanSnippet).toLowerCase().split(/\s+/).filter((w) => w.length >= 4);
  if (words.length >= 10) {
    const freq = new Map<string, number>();
    for (const w of words) freq.set(w, (freq.get(w) || 0) + 1);
    let maxFreq = 0;
    for (const v of freq.values()) if (v > maxFreq) maxFreq = v;
    if (maxFreq / words.length > 0.38) factor *= 0.68;
  }
  return factor;
}


const SYNONYM_MAP: Record<string, string[]> = {
  money: ["income", "earn", "finance", "profit"],
  earn: ["money", "income", "make"],
  make: ["earn", "build", "create"],
  guide: ["tutorial", "handbook", "overview"],
  tutorial: ["guide", "howto"],
  fast: ["quick", "rapid", "speed"],
  privacy: ["private", "anonymous", "security"],
  security: ["privacy", "encryption", "safe"],
  crypto: ["cryptography", "encryption", "pqc"],
  browser: ["web", "navigator", "client"],
  search: ["find", "lookup", "query"],
  news: ["updates", "headlines", "report"],
  code: ["programming", "software", "developer"],
  health: ["medical", "wellness", "medicine"],
};

export function stemToken(word: string): string {
  const w = word.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (w.length <= 3) return w;
  if (w.endsWith("ies") && w.length > 4) return w.slice(0, -3) + "y";
  if (w.endsWith("tion") && w.length > 6) return w.slice(0, -4);
  if (w.endsWith("ment") && w.length > 6) return w.slice(0, -4);
  if (w.endsWith("ness") && w.length > 6) return w.slice(0, -4);
  if (w.endsWith("ing") && w.length > 5) return w.slice(0, -3);
  if (w.endsWith("ed") && w.length > 4) return w.slice(0, -2);
  if (w.endsWith("ly") && w.length > 4) return w.slice(0, -2);
  if (w.endsWith("es") && w.length > 4) return w.slice(0, -2);
  if (w.endsWith("s") && !w.endsWith("ss") && w.length > 3) return w.slice(0, -1);
  return w;
}

export function expandQueryTerms(query: string): string[] {
  const base = query
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, " ")
    .split(/\s+/)
    .filter((t) => t.length >= 2);
  const out = new Set<string>(base);
  for (const t of base) {
    const stem = stemToken(t);
    if (stem.length >= 2) out.add(stem);
    const syns = SYNONYM_MAP[t] || SYNONYM_MAP[stem];
    if (syns) {
      for (const s of syns) out.add(s);
    }
  }
  return [...out];
}

export function computeFreshnessFactor(publishedAt?: string, crawledAt?: string, nowMs = Date.now()): number {
  const ts = Date.parse(publishedAt || crawledAt || "");
  if (Number.isNaN(ts)) return 1.0;
  const ageDays = Math.max(0, (nowMs - ts) / (1000 * 60 * 60 * 24));
  if (ageDays <= 7) return 1.12;
  if (ageDays <= 30) return 1.07;
  if (ageDays <= 180) return 1.02;
  if (ageDays <= 365) return 1.0;
  // Gentle decay down to 0.90 for multi-year old pages
  return Math.max(0.9, Math.round((1.0 - Math.min(0.1, (ageDays - 365) / 3650)) * 10000) / 10000);
}

function hostOfUrl(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return rawUrl;
  }
}

export function buildRankedOrganic(
  inquiry: string,
  firstHits: SearchHit[],
  secondHits: SearchHit[],
  shardCompression: { weights?: Record<string, number> } | null,
  fiveStageCoherence = 0.5,
  ledger?: RankingLedger,
  correlationLookup?: CorrelationLookup | null,
): RankedOrganicCard[] {
  let correlation: CorrelationLookup | null = correlationLookup ?? null;
  if (correlationLookup === undefined) {
    try {
      correlation = getCorrelationLedger().lookup(inquiry);
    } catch {
      correlation = null;
    }
  }
  const harvestedByUrl = new Map<string, OrganicDocument>();
  const weights = shardCompression?.weights || {};
  const activeLedger = ledger || getRankingLedger();
  const qLower = inquiry.toLowerCase().trim();
  const qTokens = qLower.replace(/[^a-z0-9\s]/g, " ").split(/\s+/).filter((t) => t.length >= 2);
  const expandedTokens = expandQueryTerms(inquiry);
  const organicByUrl = new Map(getOrganicIndex().getAll().map((d) => [canonicalizeUrl(d.url), d]));
  for (const [u, d] of organicByUrl) if (d.source === "metadata-harvest" || d.metaDescription || d.keyphrases) harvestedByUrl.set(u, d);
  // Reciprocal Rank Fusion across the incoming candidate lists: BM25F, semantic, normalized authority.
  const candidateHits = [...firstHits, ...secondHits];
  const byScoreDesc = (key: "bm25" | "semantic" | "authority") =>
    [...candidateHits].sort((a, b) => b[key] - a[key] || a.id.localeCompare(b.id)).map((h) => canonicalizeUrl(h.url) || h.url);
  const correlationByUrl = new Map<string, number>();
  if (correlation && correlation.matchedKeywords.length) {
    for (const h of candidateHits) {
      const cu = canonicalizeUrl(h.url) || h.url;
      if (correlationByUrl.has(cu)) continue;
      correlationByUrl.set(cu, crossComparativeScore(correlation, { url: cu, title: h.title, snippet: h.snippet }, harvestedByUrl.get(cu)));
    }
  }
  const corrRanking = [...correlationByUrl.entries()].filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([u]) => u);
  const rrfFused = reciprocalRankFusion([
    { name: "bm25f", weight: 1.0, ranking: byScoreDesc("bm25") },
    { name: "semantic", weight: 0.8, ranking: byScoreDesc("semantic") },
    { name: "pagerank", weight: 0.4, ranking: byScoreDesc("authority") },
    { name: "metadata-correlation", weight: corrRanking.length ? 0.7 : 0, ranking: corrRanking },
  ]);
  const meshGain = 1 + Math.max(0.05, Math.min(0.35, fiveStageCoherence * 0.25));
  const byUrl = new Map<string, RankedOrganicCard>();
  const add = (hit: SearchHit, passFactor: number) => {
    const safeUrl = sanitizeCrawlUrl(hit.url);
    if (!safeUrl) return;
    const canonUrl = canonicalizeUrl(safeUrl);
    if (!canonUrl || !/^(https?|gopher):\/\//i.test(canonUrl)) return;
    const titleLower = hit.title.toLowerCase();
    const rawSnippet = hit.snippet.replace(/\s*Next terms:.*$/i, "");
    const windowedSnippet = buildQueryAwareSnippet(rawSnippet, inquiry, 220);
    const snippetLower = windowedSnippet.toLowerCase();
    // #24 Exact-phrase & multi-term proximity bonus
    const exactPhraseTitle = qLower.length >= 3 && (titleLower === qLower || titleLower.startsWith(qLower + " ") || titleLower.includes(qLower)) ? 1.25 : 1.0;
    const exactPhraseBody = qLower.length >= 3 && snippetLower.includes(qLower) ? 1.12 : 1.0;
    const proximityBonus = computeProximityBonus(titleLower + " " + snippetLower, qTokens);
    // #23 Title, URL-slug, and heading/path field boosts
    const tokenHits = qTokens.length ? qTokens.filter((t) => titleLower.includes(t)).length / qTokens.length : 0;
    let slugHits = 0;
    try {
      const u = new URL(canonUrl);
      const slug = (u.hostname + " " + u.pathname).toLowerCase().replace(/[^a-z0-9]+/g, " ");
      slugHits = qTokens.length ? qTokens.filter((t) => slug.includes(t)).length / qTokens.length : 0;
    } catch { /* ignore */ }
    const stemMatches = expandedTokens.length
      ? expandedTokens.filter((t) => titleLower.includes(t) || snippetLower.includes(t)).length / expandedTokens.length
      : 0;
    const stemBoost = 1 + 0.08 * stemMatches;
    const fieldBoost = (1 + 0.16 * tokenHits) * (1 + 0.14 * slugHits) * stemBoost;
    // #27 Thin-content & spam demotion
    const qualityFactor = computeSpamAndThinFactor(hit.title, windowedSnippet);
    // Freshness decay factor
    const orgDoc = organicByUrl.get(canonUrl);
    const freshnessFactor = computeFreshnessFactor(orgDoc?.publishedAt, orgDoc?.crawledAt);
    // #14 Persistent learned Capstone host weight
    const hostWeight = activeLedger.getHostWeight(canonUrl);
    const shardWeight = 1 + (weights[hit.shard] || 0);
    const mesh = Math.round(meshGain * fieldBoost * (1 + 0.1 * hit.authority) * 10000) / 10000;
    // Phase 3: RRF-fused relevance (BM25F + semantic + normalized PageRank + cross-comparative metadata correlation)
    const rrfNorm = rrfFused.get(canonUrl)?.normalized ?? 0;
    const corrScore = correlationByUrl.get(canonUrl) || 0;
    const fusedRelevance = 0.6 * hit.hybrid + 0.4 * rrfNorm;
    const correlationBoost = 1 + 0.45 * corrScore;
    const capstone = Math.round(fusedRelevance * shardWeight * mesh * exactPhraseTitle * exactPhraseBody * proximityBonus * qualityFactor * freshnessFactor * hostWeight * correlationBoost * passFactor * 10000) / 10000;
    if (capstone <= 0) return;
    const prev = byUrl.get(canonUrl);
    if (prev && prev.scores.capstone >= capstone) return;
    const protocol: "https" | "gopher" = canonUrl.toLowerCase().startsWith("gopher://") ? "gopher" : "https";
    byUrl.set(canonUrl, {
      id: hit.id,
      title: hit.title,
      url: canonUrl,
      snippet: windowedSnippet,
      protocol,
      source: hit.source,
      field: hit.field,
      shard: hit.shard,
      scores: {
        bm25: hit.bm25,
        semantic: hit.semantic,
        hybrid: hit.hybrid,
        authority: hit.authority,
        mesh,
        capstone,
      },
    });
  };
  for (const h of firstHits) add(h, 1.0);
  for (const h of secondHits) add(h, 0.92);

  // #5 Near-duplicate title collapse
  const sortedRaw = [...byUrl.values()].sort(
    (a, b) => b.scores.capstone - a.scores.capstone || b.scores.hybrid - a.scores.hybrid || a.url.localeCompare(b.url),
  );
  const deduped: RankedOrganicCard[] = [];
  const seenTitles = new Set<string>();
  for (const card of sortedRaw) {
    const norm = normalizeTitleForDedup(card.title);
    if (norm.length >= 14 && seenTitles.has(norm)) continue;
    if (norm.length >= 14) seenTitles.add(norm);
    deduped.push(card);
  }

  // #21 Domain-diversity cap in Capstone 56 and Capstone 57: max 3 results per host per 50-result page
  const PAGE_SIZE = 50;
  const MAX_PER_HOST_PER_PAGE = 3;
  const remaining = [...deduped];
  const diversified: RankedOrganicCard[] = [];
  while (remaining.length > 0) {
    const pageCounts = new Map<string, number>();
    const deferred: RankedOrganicCard[] = [];
    let addedThisPage = 0;
    for (const card of remaining) {
      const host = hostOfUrl(card.url);
      const used = pageCounts.get(host) || 0;
      if (addedThisPage < PAGE_SIZE && used < MAX_PER_HOST_PER_PAGE) {
        pageCounts.set(host, used + 1);
        // Keep scores.capstone monotonically non-increasing across pages
        if (diversified.length > 0) {
          const prevCap = diversified[diversified.length - 1].scores.capstone;
          if (card.scores.capstone > prevCap) {
            card.scores.capstone = Math.max(0.0001, Math.round(prevCap * 0.999 * 10000) / 10000);
          }
        }
        diversified.push(card);
        addedThisPage++;
      } else {
        deferred.push(card);
      }
    }
    if (addedThisPage === 0) break;
    remaining.length = 0;
    remaining.push(...deferred);
  }
  return diversified;
}
