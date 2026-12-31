use vault_base::{INVALID, Result, UNSUPPORTED};
use vault_base::{data::bounded, object};
use zeroize::ZeroizeOnDrop;

pub(super) const MAX_PER_LIST: usize = 256;
pub(super) const MAX_TERM_BYTES: usize = 4096;

object! {
    /// Metadata explicitly disclosed to everyone who can read the group index.
    ///
    /// Include only values those readers may see without opening the record.
    /// Keep passwords, codes, notes and URLs containing secrets out of every field.
    /// Each list holds up to 256 terms. Each term, including the title, may contain
    /// up to 4096 UTF-8 bytes and must be free of NUL characters.
    #[derive(ZeroizeOnDrop)]
    pub struct Search {
        title: String,
        #[serde(deserialize_with = "bounded::<MAX_PER_LIST, _, _>")]
        sites: Vec<String>,
        #[serde(deserialize_with = "bounded::<MAX_PER_LIST, _, _>")]
        usernames: Vec<String>,
        #[serde(deserialize_with = "bounded::<MAX_PER_LIST, _, _>")]
        tags: Vec<String>,
        #[serde(deserialize_with = "bounded::<MAX_PER_LIST, _, _>")]
        places: Vec<String>,
    }
}

impl Search {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            sites: Vec::new(),
            usernames: Vec::new(),
            tags: Vec::new(),
            places: Vec::new(),
        }
    }

    fn lists(&self) -> [&[String]; 5] {
        [
            std::slice::from_ref(&self.title),
            &self.sites,
            &self.usernames,
            &self.tags,
            &self.places,
        ]
    }

    pub(super) fn validate(&self) -> Result<()> {
        for list in self.lists() {
            if list.len() > MAX_PER_LIST {
                return Err(UNSUPPORTED);
            }
            for term in list {
                if term.len() > MAX_TERM_BYTES {
                    return Err(UNSUPPORTED);
                }
                if term.contains('\0') {
                    return Err(INVALID);
                }
            }
        }
        Ok(())
    }

    /// Matches a nonempty, complete term exactly, preserving case, whitespace and Unicode.
    pub fn matches(&self, query: &str) -> bool {
        !query.is_empty() && self.lists().into_iter().flatten().any(|term| term == query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_terms_survive_round_trip() {
        let mut search = Search::new(" Café ");
        search.sites.push("example.test".into());
        search.usernames.push("Alice".into());
        search.tags.push("two words".into());
        search.places.push("東京".into());
        let json = serde_json::to_string(&search).unwrap();
        let decoded: Search = serde_json::from_str(&json).unwrap();
        assert!(decoded == search);
        decoded.validate().unwrap();
        for term in [" Café ", "example.test", "Alice", "two words", "東京"] {
            assert!(decoded.matches(term));
        }
        for query in ["Café", " Cafe\u{301} ", "example", "alice", "words", "京"] {
            assert!(!decoded.matches(query));
        }
        let untitled = Search::new("");
        untitled.validate().unwrap();
        assert!(!untitled.matches(""));
    }

    #[test]
    fn rejects_extra_and_duplicate_members() {
        let json = serde_json::to_string(&Search::new("test")).unwrap();
        for key in ["password", "title"] {
            let extra = format!(r#"{{"{key}":"extra",{}"#, &json[1..]);
            assert!(serde_json::from_str::<Search>(&extra).is_err());
        }
    }

    #[test]
    fn validates_term_bytes_and_list_bounds() {
        let mut search = Search::new("é".repeat(MAX_TERM_BYTES / 2));
        search.tags = vec!["a".into(); MAX_PER_LIST];
        search.validate().unwrap();
        search.title.push('x');
        assert_eq!(search.validate(), Err(UNSUPPORTED));
        search.title.clear();
        search.tags[0].push('\0');
        assert_eq!(search.validate(), Err(INVALID));
        search.tags[0] = "a".repeat(MAX_TERM_BYTES + 1);
        assert_eq!(search.validate(), Err(UNSUPPORTED));
        search.tags = vec!["a".into(); MAX_PER_LIST + 3];
        let json = serde_json::to_string(&search).unwrap();
        let decoded: Search = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.tags.len(), MAX_PER_LIST + 1);
        assert_eq!(decoded.validate(), Err(UNSUPPORTED));
    }
}
