// The game's store (netlify/lib/game.mjs) on D1. A finish is a key and nothing else, so set ignores the value.
// list(prefix) is a range scan on the primary key: every key that starts with prefix sorts in [prefix, prefix with its
// last character incremented). Keys are ASCII and SQLite compares TEXT bytewise, so the bound is exact.
// set is INSERT OR IGNORE: a finish is never rewritten, and a retry is harmless.
export function solves(db) {
  return {
    async list(prefix) {
      const end = prefix.slice(0, -1) + String.fromCharCode(prefix.charCodeAt(prefix.length - 1) + 1);
      const { results } = await db.prepare('SELECT key FROM solves WHERE key >= ?1 AND key < ?2').bind(prefix, end).all();
      return results.map(r => r.key);
    },
    set: async key => { await db.prepare('INSERT OR IGNORE INTO solves (key) VALUES (?1)').bind(key).run(); },
  };
}
