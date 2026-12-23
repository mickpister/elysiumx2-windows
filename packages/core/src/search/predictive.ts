import { getOrganicIndex, type OrganicDocument, type OrganicIndex } from "./organic.js";
import { domainOf, getCorrelationLedger, normalizeKeyword, type KeywordCorrelationLedger } from "./metadata-correlation.js";

/**
 * 100%-local real-time predictive text engine.
 *
 * PrefixTrie over harvested metadata phrases/titles/headings/keyphrases, correlated ledger
 * keywords, non-private search history and visited URLs/domains, plus bigram/trigram phrase
 * completion and bounded fuzzy prefix matching. Performs ZERO network calls and never
 * persists keystrokes; Private Mode queries are never inserted.
 */

export type PredictionType = "query" | "url" | "metadata";

export interface Prediction {
  text: string;
  inlineSuffix: string;
  type: PredictionType;
  score: number;
  sourceDomain?: string;
}

interface PhraseRecord {
  text: string;
  type: PredictionType;
  weight: number;
  domain?: string;
  url?: string;
}

interface PTrieNode {
  children: Map<string, PTrieNode>;
  phrases: PhraseRecord[];
  best: number;
}

function newNode(): PTrieNode {
  return { children: new Map(), phrases: [], best: 0 };
}

export class PredictivePrefixTrie {
  private root: PTrieNode = newNode();
  private count = 0;

  get size(): number {
    return this.count;
  }

  insert(record: PhraseRecord): void {
    const key = record.text.toLowerCase();
    if (!key) return;
    let node = this.root;
    node.best = Math.max(node.best, record.weight);
    for (const ch of key) {
      let next = node.children.get(ch);
      if (!next) {
        next = newNode();
        node.children.set(ch, next);
      }
      node = next;
      if (record.weight > node.best) node.best = record.weight;
    }
    const existing = node.phrases.find((p) => p.text.toLowerCase() === key && p.type === record.type);
    if (existing) {
      existing.weight = Math.max(existing.weight, record.weight) + 0.1;
    } else {
      node.phrases.push({ ...record });
      this.count++;
    }
  }

  private nodeFor(prefix: string): PTrieNode | null {
    let node = this.root;
    for (const ch of prefix) {
      const next = node.children.get(ch);
      if (!next) return null;
      node = next;
    }
    return node;
  }

  /** Collects completions under prefix, best-first, bounded by visit budget for < 5 ms latency. */
  complete(prefix: string, limit = 10, budget = 4000): PhraseRecord[] {
    const node = this.nodeFor(prefix.toLowerCase());
    if (!node) return [];
    const out: PhraseRecord[] = [];
    let visited = 0;
    const stack: PTrieNode[] = [node];
    while (stack.length && visited < budget) {
      // Explore highest-best children first.
      const n = stack.pop()!;
      visited++;
      for (const p of n.phrases) out.push(p);
      const kids = [...n.children.values()].sort((a, b) => a.best - b.best);
      for (const k of kids) stack.push(k);
    }
    return out.sort((a, b) => b.weight - a.weight || a.text.localeCompare(b.text)).slice(0, limit * 3);
  }

  /** Fuzzy prefix: completions for prefixes within one edit (substitution/insertion/deletion/transposition). */
  fuzzyPrefixes(prefix: string, maxVariants = 24): string[] {
    const p = prefix.toLowerCase();
    if (p.length < 3) return [];
    const out = new Set<string>();
    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789 ";
    // deletion of last char / transposition of last two
    out.add(p.slice(0, -1));
    if (p.length >= 2) out.add(p.slice(0, -2) + p[p.length - 1] + p[p.length - 2]);
    for (let i = p.length - 1; i >= Math.max(0, p.length - 3) && out.size < maxVariants; i--) {
      for (const ch of alphabet) {
        const sub = p.slice(0, i) + ch + p.slice(i + 1);
        if (sub !== p && this.nodeFor(sub)) out.add(sub);
        const ins = p.slice(0, i) + ch + p.slice(i);
        if (this.nodeFor(ins)) out.add(ins);
        if (out.size >= maxVariants) break;
      }
      const del = p.slice(0, i) + p.slice(i + 1);
      if (this.nodeFor(del)) out.add(del);
    }
    return [...out].filter((v) => v && v !== p && this.nodeFor(v)).slice(0, maxVariants);
  }
}

export class PredictiveTextEngine {
  trie = new PredictivePrefixTrie();
  private bigrams = new Map<string, Map<string, number>>();
  private trigrams = new Map<string, Map<string, number>>();
  private built = false;
  private builtAt = 0;
  private signature = "";
  networkCalls = 0;

  constructor(
    private readonly sources: {
      index?: () => OrganicIndex;
      ledger?: () => KeywordCorrelationLedger;
      history?: () => Array<{ url: string; title: string }>;
    } = {},
  ) {}

  private observePhrase(text: string): void {
    const toks = normalizeKeyword(text).split(" ").filter(Boolean);
    for (let i = 0; i + 1 < toks.length; i++) {
      let m = this.bigrams.get(toks[i]);
      if (!m) {
        m = new Map();
        this.bigrams.set(toks[i], m);
      }
      m.set(toks[i + 1], (m.get(toks[i + 1]) || 0) + 1);
      if (i + 2 < toks.length) {
        const k = `${toks[i]} ${toks[i + 1]}`;
        let t = this.trigrams.get(k);
        if (!t) {
          t = new Map();
          this.trigrams.set(k, t);
        }
        t.set(toks[i + 2], (t.get(toks[i + 2]) || 0) + 1);
      }
    }
  }

  private add(text: string, type: PredictionType, weight: number, domain?: string, url?: string): void {
    const clean = String(text || "").replace(/\s+/g, " ").trim();
    if (clean.length < 2 || clean.length > 120) return;
    this.trie.insert({ text: clean, type, weight, domain, url });
    if (type !== "url") this.observePhrase(clean);
  }

  /** Rebuilds the in-memory model from local persisted sources only. */
  rebuild(): void {
    this.trieClear();
    const index = (this.sources.index || getOrganicIndex)();
    const ledger = (this.sources.ledger || getCorrelationLedger)();
    for (const doc of index.getAll() as OrganicDocument[]) {
      const domain = domainOf(doc.url);
      const visited = doc.source === "visited-organic";
      const harvested = doc.source === "metadata-harvest";
      const base = harvested ? 3 : visited ? 2.6 : 1.6;
      if (doc.title) this.add(stripTitleSuffix(doc.title), harvested ? "metadata" : "query", base + 0.5, domain);
      for (const h of doc.headings || []) this.add(h, "metadata", base, domain);
      for (const k of doc.metaKeywords || []) this.add(k, "metadata", base + 0.3, domain);
      for (const k of doc.keyphrases || []) this.add(k, "metadata", base + 0.2, domain);
      if (doc.metaDescription) this.observePhrase(doc.metaDescription);
      if (/^https?:\/\//i.test(doc.url)) {
        const display = doc.url.replace(/^https?:\/\//i, "").replace(/\/$/, "");
        this.add(display, "url", visited ? 3.2 : 1.4, domain, doc.url);
        if (domain) this.add(domain, "url", visited ? 3.4 : 1.5, domain, `https://${domain}/`);
      }
    }
    for (const e of ledger.allEntries()) {
      this.add(e.keyword, "metadata", 2.2 + Math.min(2, Math.log1p(e.observations)));
      for (const u of e.urls.slice(0, 5)) {
        const display = u.url.replace(/^https?:\/\//i, "").replace(/\/$/, "");
        this.add(display, "url", 1.2 + u.affinity, u.domain, u.url);
      }
    }
    for (const q of ledger.getQueries()) {
      this.add(q.q, "query", 3.5 + Math.min(3, Math.log1p(q.count)));
    }
    for (const h of this.sources.history?.() || []) {
      if (!/^https?:\/\//i.test(h.url)) continue;
      const domain = domainOf(h.url);
      if (h.title) this.add(stripTitleSuffix(h.title), "query", 2.4, domain);
      this.add(h.url.replace(/^https?:\/\//i, "").replace(/\/$/, ""), "url", 3.6, domain, h.url);
      if (domain) this.add(domain, "url", 3.8, domain, `https://${domain}/`);
    }
    this.built = true;
    this.builtAt = Date.now();
    this.signature = this.computeSignature();
  }

  private trieClear(): void {
    this.trie = new PredictivePrefixTrie();
    this.bigrams = new Map();
    this.trigrams = new Map();
  }


  private computeSignature(): string {
    const index = (this.sources.index || getOrganicIndex)();
    const ledger = (this.sources.ledger || getCorrelationLedger)();
    return `${index.size}:${ledger.size}:${ledger.getQueries().length}:${(this.sources.history?.() || []).length}`;
  }

  ensureFresh(maxAgeMs = 15000): void {
    if (!this.built || Date.now() - this.builtAt > maxAgeMs) {
      if (!this.built || this.computeSignature() !== this.signature || Date.now() - this.builtAt > maxAgeMs * 4) this.rebuild();
      else this.builtAt = Date.now();
    }
  }

  /** Records a finalized non-private query (never called for Private Mode). */
  observeQuery(query: string, opts: { privateMode?: boolean } = {}): void {
    if (opts.privateMode) return;
    const ledger = (this.sources.ledger || getCorrelationLedger)();
    ledger.recordQuery(query, opts);
    this.add(normalizeKeyword(query), "query", 4);
  }

  private ngramCompletions(input: string): Array<{ text: string; weight: number }> {
    const endsWithSpace = /\s$/.test(input);
    const toks = normalizeKeyword(input).split(" ").filter(Boolean);
    if (!toks.length) return [];
    const out: Array<{ text: string; weight: number }> = [];
    if (endsWithSpace) {
      const last = toks[toks.length - 1];
      const prev = toks.length >= 2 ? `${toks[toks.length - 2]} ${last}` : "";
      const tri = prev ? this.trigrams.get(prev) : undefined;
      if (tri) for (const [w, c] of tri) out.push({ text: `${toks.join(" ")} ${w}`, weight: 2 + Math.log1p(c) });
      const bi = this.bigrams.get(last);
      if (bi) for (const [w, c] of bi) out.push({ text: `${toks.join(" ")} ${w}`, weight: 1.5 + Math.log1p(c) });
    } else if (toks.length >= 2) {
      // Complete the partial last word using trigram/bigram context.
      const partial = toks[toks.length - 1];
      const prevTok = toks[toks.length - 2];
      const head = toks.slice(0, -1).join(" ");
      const triKey = toks.length >= 3 ? `${toks[toks.length - 3]} ${prevTok}` : "";
      const tri = triKey ? this.trigrams.get(triKey) : undefined;
      if (tri) for (const [w, c] of tri) if (w.startsWith(partial) && w !== partial) out.push({ text: `${head} ${w}`, weight: 2 + Math.log1p(c) });
      const bi = this.bigrams.get(prevTok);
      if (bi) for (const [w, c] of bi) if (w.startsWith(partial) && w !== partial) out.push({ text: `${head} ${w}`, weight: 1.5 + Math.log1p(c) });
    }
    return out.sort((a, b) => b.weight - a.weight).slice(0, 6);
  }

  predict(input: string, opts: { limit?: number; privateMode?: boolean } = {}): Prediction[] {
    this.ensureFresh();
    const limit = opts.limit ?? 8;
    const raw = String(input || "");
    const lower = raw.toLowerCase();
    const trimmedLeft = lower.replace(/^\s+/, "");
    if (!trimmedLeft.trim()) return [];
    const bare = trimmedLeft.replace(/^https?:\/\//, "").replace(/^www\./, "");
    const candidates = new Map<string, { rec: PhraseRecord; score: number }>();
    const consider = (rec: PhraseRecord, bonus: number) => {
      const key = rec.type + "|" + rec.text.toLowerCase();
      const score = rec.weight + bonus;
      const prev = candidates.get(key);
      if (!prev || prev.score < score) candidates.set(key, { rec, score });
    };
    for (const p of this.trie.complete(trimmedLeft, limit)) consider(p, 3);
    if (bare !== trimmedLeft) for (const p of this.trie.complete(bare, limit)) if (p.type === "url") consider(p, 3.2);
    // Word-level prefix: "money" typed alone can complete titles containing it at the start after stripping.
    const lastWord = trimmedLeft.split(/\s+/).pop() || "";
    if (!trimmedLeft.includes(" ") && lastWord.length >= 2) {
      // also match phrases whose later words start with input (e.g. "make money" for "make m")
    }
    for (const n of this.ngramCompletions(raw)) consider({ text: n.text, type: "query", weight: n.weight }, 1.2);
    if (candidates.size < limit) {
      for (const variant of this.trie.fuzzyPrefixes(trimmedLeft.trim())) {
        for (const p of this.trie.complete(variant, 3)) consider(p, 0.4);
      }
    }
    const typedNorm = raw.replace(/^\s+/, "");
    const ranked = [...candidates.values()]
      .sort((a, b) => b.score - a.score || a.rec.text.length - b.rec.text.length || a.rec.text.localeCompare(b.rec.text))
      .slice(0, limit * 2);
    const out: Prediction[] = [];
    const seen = new Set<string>();
    for (const { rec, score } of ranked) {
      const dedupeKey = rec.text.toLowerCase();
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      let inlineSuffix = "";
      const textLower = rec.text.toLowerCase();
      if (rec.type !== "url" && textLower.startsWith(typedNorm.toLowerCase()) && textLower.length > typedNorm.length) {
        inlineSuffix = rec.text.slice(typedNorm.length);
      } else if (rec.type === "url") {
        const cmp = typedNorm.toLowerCase().replace(/^https?:\/\//, "");
        if (cmp && textLower.startsWith(cmp) && textLower.length > cmp.length) inlineSuffix = rec.text.slice(cmp.length);
      }
      out.push({
        text: rec.type === "url" && rec.url ? rec.url : rec.text,
        inlineSuffix,
        type: rec.type,
        score: Math.round(score * 1000) / 1000,
        sourceDomain: rec.domain,
      });
      if (out.length >= limit) break;
    }
    // Prefer an inline completion at the top when available.
    const inlineIdx = out.findIndex((p) => p.inlineSuffix);
    if (inlineIdx > 0) {
      const [inline] = out.splice(inlineIdx, 1);
      out.unshift(inline);
    }
    return out;
  }
}

function stripTitleSuffix(title: string): string {
  return title.replace(/\s+[|\-–—]\s+[^|\-–—]{1,40}$/, "").trim() || title;
}

let sharedPredictive: PredictiveTextEngine | null = null;
let historyProvider: () => Array<{ url: string; title: string }> = () => [];

export function setPredictiveHistoryProvider(fn: () => Array<{ url: string; title: string }>): void {
  historyProvider = fn;
  sharedPredictive = null;
}

export function getPredictiveEngine(): PredictiveTextEngine {
  if (!sharedPredictive) sharedPredictive = new PredictiveTextEngine({ history: () => historyProvider() });
  return sharedPredictive;
}

export function predictOmnibox(input: string, opts: { limit?: number; privateMode?: boolean } = {}): Prediction[] {
  return getPredictiveEngine().predict(input, opts);
}
