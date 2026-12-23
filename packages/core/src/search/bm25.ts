import { contentTerms, stem, tokenize } from "../engine/nlp.js";
import type { CorpusDocument } from "./types.js";

/**
 * Field-weighted BM25F (Phase 3 IR).
 *
 * Each document is split into five fields with independent weights and length
 * normalization (b_f): title, url/slug, headings + meta keywords (+ keyphrases),
 * meta description, and body. Per-field term frequencies are length-normalized
 * separately and then combined into a single pseudo term frequency, so a query
 * term in the title counts more than the same term buried in the body.
 *
 * Incremental: postings, per-document field data and running per-field length
 * sums are updated in O(document terms) per insert/remove, so there is no
 * O(N) average recomputation and no O(N^2) rebuild when indexing 50k+ docs.
 */

export type Bm25Field = "title" | "url" | "headings" | "description" | "body";

export const BM25F_FIELDS: readonly Bm25Field[] = ["title", "url", "headings", "description", "body"];

export interface Bm25FieldConfig {
  weight: number;
  b: number;
}

export const DEFAULT_BM25F_CONFIG: Record<Bm25Field, Bm25FieldConfig> = {
  title: { weight: 3.2, b: 0.6 },
  url: { weight: 2.0, b: 0.5 },
  headings: { weight: 1.8, b: 0.65 },
  description: { weight: 1.4, b: 0.75 },
  body: { weight: 1.0, b: 0.75 },
};

interface DocFields {
  /** term -> per-field raw frequency */
  tf: Map<string, number[]>;
  lengths: number[];
}

export function urlSlugText(doc: CorpusDocument): string {
  try {
    const u = new URL(doc.url);
    return (u.hostname.replace(/^www\./, "") + " " + decodeURIComponent(u.pathname)).replace(/[^\p{L}\p{N}]+/gu, " ");
  } catch {
    return (doc.url || doc.path || "").replace(/[^\p{L}\p{N}]+/gu, " ");
  }
}

export function documentFields(doc: CorpusDocument): Record<Bm25Field, string> {
  return {
    title: doc.title || "",
    url: urlSlugText(doc) + " " + (doc.path || "").replace(/\//g, " "),
    headings: [...(doc.headings || []), ...(doc.metaKeywords || []), ...(doc.keyphrases || [])].join(" "),
    description: doc.metaDescription || "",
    body: doc.text || "",
  };
}

export class Bm25Index {
  readonly k1: number;
  readonly b: number;
  readonly fieldConfig: Record<Bm25Field, Bm25FieldConfig>;
  private docs = new Map<string, CorpusDocument>();
  private fields = new Map<string, DocFields>();
  private postings = new Map<string, Map<string, number[]>>();
  private lengthSums: number[] = BM25F_FIELDS.map(() => 0);
  private totalLength = 0;

  constructor(k1 = 1.2, b = 0.75, fieldConfig: Partial<Record<Bm25Field, Partial<Bm25FieldConfig>>> = {}) {
    this.k1 = k1;
    this.b = b;
    this.fieldConfig = { ...DEFAULT_BM25F_CONFIG };
    for (const f of BM25F_FIELDS) {
      this.fieldConfig[f] = { ...DEFAULT_BM25F_CONFIG[f], ...(fieldConfig[f] || {}) };
    }
  }

  clear(): void {
    this.docs.clear();
    this.fields.clear();
    this.postings.clear();
    this.lengthSums = BM25F_FIELDS.map(() => 0);
    this.totalLength = 0;
  }

  add(doc: CorpusDocument): void {
    this.remove(doc.id);
    const texts = documentFields(doc);
    const tf = new Map<string, number[]>();
    const lengths: number[] = [];
    BM25F_FIELDS.forEach((field, fi) => {
      const allowed = contentTerms(tokenize(texts[field]));
      const stream = tokenize(texts[field]).filter((t) => allowed.has(stemOf(t)));
      lengths.push(stream.length);
      for (const t of stream) {
        const s = stemOf(t);
        let arr = tf.get(s);
        if (!arr) {
          arr = BM25F_FIELDS.map(() => 0);
          tf.set(s, arr);
        }
        arr[fi]++;
      }
    });
    // Fallback: ensure every content term is represented even if stemming filter missed it.
    this.docs.set(doc.id, doc);
    this.fields.set(doc.id, { tf, lengths });
    lengths.forEach((l, i) => {
      this.lengthSums[i] += l;
      this.totalLength += l;
    });
    for (const [term, arr] of tf) {
      let posting = this.postings.get(term);
      if (!posting) {
        posting = new Map();
        this.postings.set(term, posting);
      }
      posting.set(doc.id, arr);
    }
  }

  remove(id: string): void {
    const prev = this.fields.get(id);
    if (!prev || !this.docs.has(id)) return;
    this.docs.delete(id);
    this.fields.delete(id);
    prev.lengths.forEach((l, i) => {
      this.lengthSums[i] -= l;
      this.totalLength -= l;
    });
    for (const term of prev.tf.keys()) {
      const posting = this.postings.get(term);
      if (!posting) continue;
      posting.delete(id);
      if (posting.size === 0) this.postings.delete(term);
    }
  }

  private avgLen(fieldIndex: number): number {
    return this.docs.size ? this.lengthSums[fieldIndex] / this.docs.size : 0;
  }

  get avgLength(): number {
    return this.docs.size ? this.totalLength / this.docs.size : 0;
  }

  size(): number {
    return this.docs.size;
  }

  document(id: string): CorpusDocument | undefined {
    return this.docs.get(id);
  }

  all(): CorpusDocument[] {
    return [...this.docs.values()];
  }

  /** Document frequency of a (stemmed) term. */
  documentFrequency(term: string): number {
    return this.postings.get(term)?.size || 0;
  }

  vocabularySize(): number {
    return this.postings.size;
  }

  /** BM25F pseudo term-frequency of a stemmed term in a document. */
  pseudoTf(term: string, id: string): number {
    const arr = this.fields.get(id)?.tf.get(term);
    if (!arr) return 0;
    const lengths = this.fields.get(id)!.lengths;
    let wtf = 0;
    BM25F_FIELDS.forEach((field, fi) => {
      if (!arr[fi]) return;
      const cfg = this.fieldConfig[field];
      const avg = this.avgLen(fi) || 1;
      const norm = 1 - cfg.b + cfg.b * (lengths[fi] / avg);
      wtf += (cfg.weight * arr[fi]) / (norm || 1);
    });
    return wtf;
  }

  scoreTerm(term: string, id: string): number {
    const posting = this.postings.get(term);
    if (!posting) return 0;
    const N = this.docs.size || 1;
    const df = posting.size;
    const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
    const wtf = this.pseudoTf(term, id);
    if (wtf <= 0) return 0;
    return idf * ((wtf * (this.k1 + 1)) / (wtf + this.k1));
  }

  search(query: string, limit = 12, allowed?: Set<string>): Array<{ id: string; score: number }> {
    const qTerms = [...contentTerms(tokenize(query))];
    const N = this.docs.size || 1;
    const scores = new Map<string, number>();
    for (const term of qTerms) {
      const posting = this.postings.get(term);
      if (!posting) continue;
      const df = posting.size;
      const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
      for (const [id, arr] of posting) {
        if (allowed && !allowed.has(id)) continue;
        const lengths = this.fields.get(id)?.lengths;
        if (!lengths) continue;
        let wtf = 0;
        for (let fi = 0; fi < BM25F_FIELDS.length; fi++) {
          if (!arr[fi]) continue;
          const cfg = this.fieldConfig[BM25F_FIELDS[fi]];
          const avg = this.avgLen(fi) || 1;
          const norm = 1 - cfg.b + cfg.b * (lengths[fi] / avg);
          wtf += (cfg.weight * arr[fi]) / (norm || 1);
        }
        if (wtf <= 0) continue;
        const add = idf * ((wtf * (this.k1 + 1)) / (wtf + this.k1));
        scores.set(id, (scores.get(id) || 0) + add);
      }
    }
    return [...scores.entries()]
      .map(([id, score]) => ({ id, score }))
      .sort((a, b) => b.score - a.score || a.id.localeCompare(b.id))
      .slice(0, limit);
  }
}

function stemOf(token: string): string {
  return stem(token);
}
