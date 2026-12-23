import { contentTerms, tokenize } from "../engine/nlp.js";
import type { CorpusDocument } from "./types.js";

/**
 * Incremental inverted TF-IDF semantic index (Phase 3 IR).
 *
 * Documents store only their raw term frequencies. Document frequency (df) is
 * maintained incrementally on insert/remove, and TF-IDF vectors are computed
 * lazily at query time for candidate documents reached through the inverted
 * postings of the query terms. Inserting a document is therefore O(document
 * terms) instead of rebuilding every vector in the corpus (the previous O(N)
 * rebuild per insert, i.e. O(N^2) for a full refresh), so indexing scales to
 * 50k+ documents.
 */
export class SemanticIndex {
  private docs = new Map<string, CorpusDocument>();
  private termFreqs = new Map<string, Map<string, number>>();
  private postings = new Map<string, Set<string>>();
  private df = new Map<string, number>();
  /** Counts lazy scoring work; used by tests to prove candidate-only evaluation. */
  scoredCandidates = 0;

  clear(): void {
    this.docs.clear();
    this.termFreqs.clear();
    this.postings.clear();
    this.df.clear();
  }

  add(doc: CorpusDocument): void {
    if (this.docs.has(doc.id)) this.remove(doc.id);
    const terms = [...contentTerms(tokenize(`${doc.title} ${doc.text} ${(doc.headings || []).join(" ")} ${doc.metaDescription || ""}`))];
    // contentTerms is a set; recover frequencies from the token stream with the same stemming.
    const tf = new Map<string, number>();
    const stream = tokenize(`${doc.title} ${doc.text} ${(doc.headings || []).join(" ")} ${doc.metaDescription || ""}`);
    for (const raw of stream) {
      for (const t of contentTerms([raw])) tf.set(t, (tf.get(t) || 0) + 1);
    }
    for (const t of terms) if (!tf.has(t)) tf.set(t, 1);
    this.docs.set(doc.id, doc);
    this.termFreqs.set(doc.id, tf);
    for (const t of tf.keys()) {
      let p = this.postings.get(t);
      if (!p) {
        p = new Set();
        this.postings.set(t, p);
      }
      p.add(doc.id);
      this.df.set(t, p.size);
    }
  }

  remove(id: string): void {
    const tf = this.termFreqs.get(id);
    if (!tf) return;
    this.docs.delete(id);
    this.termFreqs.delete(id);
    for (const t of tf.keys()) {
      const p = this.postings.get(t);
      if (!p) continue;
      p.delete(id);
      if (p.size === 0) {
        this.postings.delete(t);
        this.df.delete(t);
      } else {
        this.df.set(t, p.size);
      }
    }
  }

  size(): number {
    return this.docs.size;
  }

  private idf(term: string): number {
    const n = this.docs.size || 1;
    return Math.log((1 + n) / (1 + (this.df.get(term) || 0))) + 1;
  }

  private docNorm(id: string): number {
    const tf = this.termFreqs.get(id);
    if (!tf) return 1;
    let s = 0;
    for (const [t, c] of tf) {
      const w = (1 + Math.log(c)) * this.idf(t);
      s += w * w;
    }
    return Math.sqrt(s) || 1;
  }

  vectorize(text: string): Record<string, number> {
    const stream = tokenize(text);
    const tf = new Map<string, number>();
    for (const raw of stream) {
      for (const t of contentTerms([raw])) tf.set(t, (tf.get(t) || 0) + 1);
    }
    const v: Record<string, number> = {};
    for (const [t, c] of tf) v[t] = (1 + Math.log(c)) * this.idf(t);
    const norm = Math.sqrt(Object.values(v).reduce((s, x) => s + x * x, 0)) || 1;
    const nv: Record<string, number> = {};
    for (const [t, x] of Object.entries(v)) nv[t] = x / norm;
    return nv;
  }

  cosine(a: Record<string, number>, b: Record<string, number>): number {
    let s = 0;
    const [small, large] = Object.keys(a).length < Object.keys(b).length ? [a, b] : [b, a];
    for (const [t, x] of Object.entries(small)) s += x * (large[t] || 0);
    return Math.max(0, s);
  }

  /** Cosine similarity between a query vector and a stored document, computed lazily. */
  similarity(queryVec: Record<string, number>, id: string): number {
    const tf = this.termFreqs.get(id);
    if (!tf) return 0;
    const norm = this.docNorm(id);
    let dot = 0;
    for (const [t, q] of Object.entries(queryVec)) {
      const c = tf.get(t);
      if (!c) continue;
      dot += q * (((1 + Math.log(c)) * this.idf(t)) / norm);
    }
    return Math.max(0, dot);
  }

  search(query: string, limit = 12, allowed?: Set<string>): Array<{ id: string; score: number }> {
    const q = this.vectorize(query);
    const candidates = new Set<string>();
    for (const t of Object.keys(q)) {
      const p = this.postings.get(t);
      if (!p) continue;
      for (const id of p) if (!allowed || allowed.has(id)) candidates.add(id);
    }
    const out: Array<{ id: string; score: number }> = [];
    for (const id of candidates) {
      this.scoredCandidates++;
      const score = this.similarity(q, id);
      if (score > 0) out.push({ id, score });
    }
    return out.sort((a, b) => b.score - a.score || a.id.localeCompare(b.id)).slice(0, limit);
  }
}

export function hybridFuse(bm25: number, semantic: number, authority: number, alpha = 0.55): number {
  const bm = bm25 / (1 + bm25);
  return alpha * bm + (1 - alpha) * semantic + 0.08 * authority;
}

export interface RrfRanking {
  id: string;
  rank: number;
}

export interface RrfSignal {
  name: string;
  weight: number;
  /** Document ids ordered best-first. */
  ranking: string[];
}

/**
 * Reciprocal Rank Fusion: score(d) = sum_s w_s / (k + rank_s(d)).
 * Rank-based fusion avoids BM25 score saturation and makes heterogeneous
 * signals (BM25F, semantic cosine, normalized PageRank, metadata correlation)
 * comparable. Returns raw RRF scores plus a [0,1] normalization against the
 * theoretical maximum (all signals ranking the doc first).
 */
export function reciprocalRankFusion(
  signals: RrfSignal[],
  k = 60,
): Map<string, { score: number; normalized: number; ranks: Record<string, number> }> {
  const out = new Map<string, { score: number; normalized: number; ranks: Record<string, number> }>();
  let maxPossible = 0;
  for (const s of signals) {
    if (s.ranking.length) maxPossible += s.weight / (k + 1);
    s.ranking.forEach((id, i) => {
      let row = out.get(id);
      if (!row) {
        row = { score: 0, normalized: 0, ranks: {} };
        out.set(id, row);
      }
      const rank = i + 1;
      if (row.ranks[s.name] !== undefined) return;
      row.ranks[s.name] = rank;
      row.score += s.weight / (k + rank);
    });
  }
  for (const row of out.values()) {
    row.normalized = maxPossible > 0 ? Math.min(1, row.score / maxPossible) : 0;
  }
  return out;
}
