/** The part of `sdk/db` this repository uses, kept in memory. It does not check types or SQL. */
const column = () => {
  const col = {};
  for (const m of ['primaryKey', 'notNull', 'unique', 'default']) col[m] = () => col;
  return col;
};
export const text = column;
export const integer = column;
export const real = column;

export function table(name, columns) {
  const t = { _name: name };
  for (const [key, col] of Object.entries(columns)) t[key] = Object.assign(col, { key });
  return t;
}

export const eq = (c, v) => (row) => row[c.key] === v;
export const gt = (c, v) => (row) => row[c.key] > v;
export const lt = (c, v) => (row) => row[c.key] < v;
export const inArray = (c, list) => (row) => list.includes(row[c.key]);
export const asc = (c) => ({ key: c.key, dir: 1 });
export const desc = (c) => ({ key: c.key, dir: -1 });

const tables = new Map();
const rowsOf = (t) => tables.get(t._name) ?? tables.set(t._name, []).get(t._name);

export const db = {
  reset: () => tables.clear(),
  $count: async (t, where) => rowsOf(t).filter(where ?? (() => true)).length,
  select: () => ({
    from(t) {
      let where = () => true;
      let order = null;
      let max = Infinity;
      const all = async () => {
        const rows = rowsOf(t).filter(where);
        if (order) rows.sort((a, b) => (a[order.key] > b[order.key] ? order.dir : a[order.key] < b[order.key] ? -order.dir : 0));
        return rows.slice(0, max).map((r) => ({ ...r }));
      };
      const q = {
        where: (w) => ((where = w), q),
        orderBy: (o) => ((order = o), q),
        limit: (n) => ((max = n), q),
        all,
        get: async () => (await all())[0] ?? null,
      };
      return q;
    },
  }),
  insert: (t) => ({
    values(values) {
      let conflict = null;
      const q = {
        onConflictDoUpdate: ({ target, set }) => ((conflict = { key: target.key, set }), q),
        run: async () => {
          for (const row of [values].flat()) {
            const old = conflict && rowsOf(t).find((r) => r[conflict.key] === row[conflict.key]);
            if (old) Object.assign(old, conflict.set);
            else rowsOf(t).push({ ...row });
          }
        },
      };
      return q;
    },
  }),
  delete: (t) => {
    let where = () => true;
    const q = {
      where: (w) => ((where = w), q),
      run: async () => tables.set(t._name, rowsOf(t).filter((r) => !where(r))),
    };
    return q;
  },
};
