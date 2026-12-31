//! An array of tables taken apart, whether written as `[[…]]` or inline, so an
//! entry moves or goes with its own comments while blank lines and indentation
//! stay where they are.

use toml_edit::{Array, ArrayOfTables, Decor, InlineTable, Item, RawString, Table, Value};

use super::edit_table;

#[derive(Default)]
pub(super) struct List {
    pub entries: Vec<Entry>,
    /// The inline array the entries came from; `None` for `[[…]]`.
    array: Option<Array>,
    /// The whitespace before each place in the list.
    spacing: Vec<String>,
    /// A comment beside an inline array's `[`.
    head: String,
    /// What stands before an inline array's `]`.
    end: String,
}

pub(super) struct Entry {
    item: Item,
    comment_above: String,
    /// Inline only: a `[[…]]` entry holds its own.
    comment_beside: String,
}

impl Entry {
    pub fn text(&self, key: &str) -> Option<&str> {
        self.item.get(key)?.as_str()
    }

    /// The entry's table, made empty first if it holds something else.
    pub fn table(&mut self) -> &mut Item {
        if !self.item.is_table_like() {
            self.item = Item::Value(InlineTable::new().into());
        }
        &mut self.item
    }
}

/// `edit` on the list `owner` holds under `key`. One made new takes the form of
/// `owner`, and one left empty is removed.
pub(super) fn edit_list(
    owner: &mut Item,
    key: &str,
    edit: impl FnOnce(&mut List) -> Result<(), String>,
) -> Result<(), String> {
    let mut list = List::read(owner, key)?;
    edit(&mut list)?;
    list.write(owner, key);
    Ok(())
}

impl List {
    pub fn read(owner: &Item, key: &str) -> Result<Self, String> {
        match owner.get(key) {
            None => {
                let heads_owner = owner
                    .as_table()
                    .is_some_and(|t| !t.is_implicit() && t.get_values().is_empty());
                Ok(Self {
                    array: (!owner.is_table()).then(Array::new),
                    spacing: heads_owner.then(String::new).into_iter().collect(),
                    ..Self::default()
                })
            }
            Some(Item::ArrayOfTables(tables)) => Ok(Self::of_tables(tables)),
            Some(Item::Value(Value::Array(array))) => Ok(Self::of_array(array)),
            Some(_) => Err(format!("`{key}` is not an array of tables")),
        }
    }

    fn of_tables(tables: &ArrayOfTables) -> Self {
        let (entries, spacing) = tables
            .iter()
            .map(|table| {
                let prefix = raw(table.decor().prefix(), "\n");
                let at = prefix.find('#').map_or(prefix.len(), |comment| {
                    prefix[..comment].rfind('\n').map_or(0, |line| line + 1)
                });
                let entry = Entry {
                    item: Item::Table(table.clone()),
                    comment_above: prefix[at..].to_string(),
                    comment_beside: String::new(),
                };
                (entry, prefix[..at].to_string())
            })
            .unzip();
        Self {
            entries,
            spacing,
            array: None,
            ..Self::default()
        }
    }

    fn of_array(array: &Array) -> Self {
        let mut list = Self {
            array: Some(array.clone()),
            ..Self::default()
        };
        let mut before = String::new();
        for (at, value) in array.iter().enumerate() {
            before += raw(value.decor().prefix(), if at == 0 { "" } else { " " });
            let (beside, lead) = beside_and_after(&before);
            list.put_beside_last(beside);
            let split = match lead.contains('#') {
                true => lead.rfind('\n').unwrap_or_default(),
                false => 0,
            };
            list.spacing.push(lead[split..].to_string());
            list.entries.push(Entry {
                item: Item::Value(value.clone()),
                comment_above: lead[..split].to_string(),
                comment_beside: String::new(),
            });
            before = raw(value.decor().suffix(), "").to_string();
        }
        before += array.trailing().as_str().unwrap_or_default();
        let (beside, end) = beside_and_after(&before);
        list.put_beside_last(beside);
        list.end = end.to_string();
        list
    }

    fn put_beside_last(&mut self, comment: &str) {
        match self.entries.last_mut() {
            Some(entry) => entry.comment_beside = comment.to_string(),
            None => self.head = comment.to_string(),
        }
    }

    pub fn blank(&self) -> Entry {
        Entry {
            item: match self.array {
                Some(_) => Item::Value(InlineTable::new().into()),
                None => Item::Table(Table::new()),
            },
            comment_above: String::new(),
            comment_beside: String::new(),
        }
    }

    /// Lays an array of one line out anew for the entries it now has: one
    /// stays on the line, and more go on a line each.
    pub fn wrap(&mut self) {
        let Some(array) = &mut self.array else { return };
        let one = self.entries.len() == 1;
        let (before, end) = if one { (" ", " ") } else { ("\n  ", "\n") };
        self.spacing = vec![before.to_string(); self.entries.len()];
        self.end = end.to_string();
        array.set_trailing_comma(!one);
    }

    pub fn is_one_line(&self) -> bool {
        let comments = self.entries.iter().map(|e| &e.comment_beside);
        self.array.is_some()
            && !(self.spacing.iter().chain(comments))
                .chain([&self.head, &self.end])
                .any(|s| s.contains(['\n', '#']))
    }

    fn space(&self, place: usize) -> &str {
        match (self.spacing.get(place), self.spacing.last()) {
            (Some(space), _) => space,
            (None, _) if self.array.is_none() => "\n",
            (None, Some(last)) if place > 1 || last.contains('\n') => last,
            (None, _) if place == 0 => "",
            (None, _) => " ",
        }
    }

    pub fn write(mut self, owner: &mut Item, key: &str) {
        let spaces: Vec<String> = (0..self.entries.len())
            .map(|place| self.space(place).to_string())
            .collect();
        let entries = std::mem::take(&mut self.entries).into_iter().zip(spaces);
        let list = match self.array {
            _ if entries.len() == 0 => None,
            None => Some(Item::ArrayOfTables(tables(entries))),
            Some(mut array) => {
                array.clear();
                let mut beside = self.head;
                for (entry, space) in entries {
                    let mut value = entry.item.into_value().unwrap_or_else(|item| {
                        unreachable!("an array's entry is a value, not {item:?}")
                    });
                    let lead = join(&beside, &(entry.comment_above + &space));
                    *value.decor_mut() = Decor::new(lead, "");
                    array.push_formatted(value);
                    beside = entry.comment_beside;
                }
                array.set_trailing(join(&beside, &self.end));
                Some(Item::Value(array.into()))
            }
        };
        edit_table(owner, |owner| match (list, owner.get_mut(key)) {
            (None, _) => {
                owner.remove(key);
            }
            // In place, as an insert would drop the key's own formatting.
            (Some(list), Some(old)) => *old = list,
            (Some(list), None) => {
                owner.insert(key, list);
            }
        });
    }
}

/// A gap's comment on the line it starts on, and the rest from the line's end.
fn beside_and_after(gap: &str) -> (&str, &str) {
    match gap.find('\n') {
        Some(line) if gap[..line].contains('#') => {
            (gap[..line].trim_end_matches('\r'), &gap[line..])
        }
        _ => ("", gap),
    }
}

fn join(comment: &str, rest: &str) -> String {
    let ends = comment.is_empty() || rest.starts_with('\n');
    format!("{comment}{}{rest}", if ends { "" } else { "\n" })
}

fn raw<'a>(raw: Option<&'a RawString>, default: &'a str) -> &'a str {
    raw.and_then(RawString::as_str).unwrap_or(default)
}

/// A table is printed at the place it was read from, so tables out of that
/// order lose their places and follow their owner.
fn tables(entries: impl Iterator<Item = (Entry, String)>) -> ArrayOfTables {
    let mut tables: Vec<Table> = entries
        .filter_map(|(entry, space)| {
            let mut table = entry.item.into_table().ok()?;
            table.decor_mut().set_prefix(space + &entry.comment_above);
            Some(table)
        })
        .collect();
    if !tables.iter().filter_map(Table::position).is_sorted() {
        tables.iter_mut().for_each(unplace);
    }
    let mut list = ArrayOfTables::new();
    for table in tables {
        list.push(table);
    }
    list
}

fn unplace(table: &mut Table) {
    table.set_position(None);
    for (_, item) in table.iter_mut() {
        match item {
            Item::Table(child) => unplace(child),
            Item::ArrayOfTables(children) => children.iter_mut().for_each(unplace),
            _ => {}
        }
    }
}
