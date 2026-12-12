// The shape of a long-form article (Article.tsx renders it). Each article
// is one module with an English and a German text of the same shape, so
// its words load only when it is opened.
//
// Inline text may hold [words](target) links, `code` and **bold**. A target
// is a guide's id (paths.ts GUIDE_PATHS: "move", "ownDomain", "compare",
// "quantum", ...), "pricing", an app path ("/signup"), an anchor ("#faq")
// or an https:// URL. {tokens} are the plans' live numbers (Article.tsx
// facts): {freeSize}, {freeDomains}, {freeMailboxes}, {freeAliases},
// {bizMonth}, {bizYear}, {bizSize}, {bizDomains}, {bizMailboxes},
// {bizAliases}, {proMonth}, {proYear}, {proSize}, {proMailboxes}.

export type Block =
  | { p: string }
  | { h3: string }
  | { ul: string[] }
  | { ol: string[] }
  | { steps: { title: string; body: string[] }[] }
  /** A table: the first cell of each row is its label; on phones each row becomes a block. */
  | { table: { head: string[]; rows: string[][] } }
  /** A boxed remark (gd-note). */
  | { note: string };

export type ArticleText = {
  title: string;
  lead: string;
  sections: { id: string; title: string; blocks: Block[] }[];
  faq: { q: string; a: string }[];
  /** Where the other providers' facts come from (as of the article's date). */
  sources?: string[];
};

export type ArticleModule = { en: ArticleText; de: ArticleText };
