//! Realistic Russian display-name generator for VKS room participants.
//!
//! Port of `internal/vks/olc/core/names` + `internal/vks/names.go`.
//! Ensures feminine first names pair with feminine surname endings and
//! occasionally emits casual latin/nickname/abbreviated forms seen in real calls.

use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use parking_lot::RwLock;
use rand::Rng;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NamesError {
    #[error("names: read {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("names: dictionary file is empty: {0}")]
    EmptyDictionary(String),
}

#[derive(Clone)]
struct NamePool {
    first: Vec<String>,
    last: Vec<String>,
}

struct FirstName {
    ru: &'static str,
    latin: &'static str,
    nick: &'static str,
    female: bool,
}

struct Surname {
    ru: &'static str,
    latin: &'static str,
}

const FIRST_NAMES: &[FirstName] = &[
    // male
    FirstName {
        ru: "Александр",
        latin: "aleksandr",
        nick: "Саша",
        female: false,
    },
    FirstName {
        ru: "Сергей",
        latin: "sergey",
        nick: "Серёга",
        female: false,
    },
    FirstName {
        ru: "Дмитрий",
        latin: "dmitriy",
        nick: "Дима",
        female: false,
    },
    FirstName {
        ru: "Андрей",
        latin: "andrey",
        nick: "Андрюха",
        female: false,
    },
    FirstName {
        ru: "Алексей",
        latin: "alexey",
        nick: "Лёха",
        female: false,
    },
    FirstName {
        ru: "Максим",
        latin: "maksim",
        nick: "Макс",
        female: false,
    },
    FirstName {
        ru: "Иван",
        latin: "ivan",
        nick: "Ваня",
        female: false,
    },
    FirstName {
        ru: "Михаил",
        latin: "mikhail",
        nick: "Миша",
        female: false,
    },
    FirstName {
        ru: "Артём",
        latin: "artyom",
        nick: "Тёма",
        female: false,
    },
    FirstName {
        ru: "Никита",
        latin: "nikita",
        nick: "Ник",
        female: false,
    },
    FirstName {
        ru: "Кирилл",
        latin: "kirill",
        nick: "Кир",
        female: false,
    },
    FirstName {
        ru: "Роман",
        latin: "roman",
        nick: "Рома",
        female: false,
    },
    FirstName {
        ru: "Денис",
        latin: "denis",
        nick: "Дэн",
        female: false,
    },
    FirstName {
        ru: "Павел",
        latin: "pavel",
        nick: "Паша",
        female: false,
    },
    FirstName {
        ru: "Владимир",
        latin: "vladimir",
        nick: "Вова",
        female: false,
    },
    FirstName {
        ru: "Егор",
        latin: "egor",
        nick: "Егор",
        female: false,
    },
    FirstName {
        ru: "Антон",
        latin: "anton",
        nick: "Тоха",
        female: false,
    },
    FirstName {
        ru: "Игорь",
        latin: "igor",
        nick: "Игорёк",
        female: false,
    },
    FirstName {
        ru: "Олег",
        latin: "oleg",
        nick: "Олег",
        female: false,
    },
    FirstName {
        ru: "Юрий",
        latin: "yuri",
        nick: "Юра",
        female: false,
    },
    // female
    FirstName {
        ru: "Елена",
        latin: "elena",
        nick: "Лена",
        female: true,
    },
    FirstName {
        ru: "Ольга",
        latin: "olga",
        nick: "Оля",
        female: true,
    },
    FirstName {
        ru: "Анна",
        latin: "anna",
        nick: "Аня",
        female: true,
    },
    FirstName {
        ru: "Мария",
        latin: "maria",
        nick: "Маша",
        female: true,
    },
    FirstName {
        ru: "Наталья",
        latin: "natalya",
        nick: "Ната",
        female: true,
    },
    FirstName {
        ru: "Ирина",
        latin: "irina",
        nick: "Ира",
        female: true,
    },
    FirstName {
        ru: "Светлана",
        latin: "svetlana",
        nick: "Света",
        female: true,
    },
    FirstName {
        ru: "Татьяна",
        latin: "tatyana",
        nick: "Таня",
        female: true,
    },
    FirstName {
        ru: "Юлия",
        latin: "yuliya",
        nick: "Юля",
        female: true,
    },
    FirstName {
        ru: "Екатерина",
        latin: "ekaterina",
        nick: "Катя",
        female: true,
    },
    FirstName {
        ru: "Дарья",
        latin: "darya",
        nick: "Даша",
        female: true,
    },
    FirstName {
        ru: "Анастасия",
        latin: "anastasia",
        nick: "Настя",
        female: true,
    },
    FirstName {
        ru: "Полина",
        latin: "polina",
        nick: "Поля",
        female: true,
    },
    FirstName {
        ru: "Виктория",
        latin: "viktoriya",
        nick: "Вика",
        female: true,
    },
    FirstName {
        ru: "Ксения",
        latin: "ksenia",
        nick: "Ксюша",
        female: true,
    },
    FirstName {
        ru: "Елизавета",
        latin: "elizaveta",
        nick: "Лиза",
        female: true,
    },
    FirstName {
        ru: "Александра",
        latin: "alexandra",
        nick: "Саша",
        female: true,
    },
    FirstName {
        ru: "Валерия",
        latin: "valeriya",
        nick: "Лера",
        female: true,
    },
    FirstName {
        ru: "София",
        latin: "sofia",
        nick: "Соня",
        female: true,
    },
    FirstName {
        ru: "Алина",
        latin: "alina",
        nick: "Алина",
        female: true,
    },
];

const SURNAMES: &[Surname] = &[
    Surname {
        ru: "Иванов",
        latin: "ivanov",
    },
    Surname {
        ru: "Смирнов",
        latin: "smirnov",
    },
    Surname {
        ru: "Кузнецов",
        latin: "kuznetsov",
    },
    Surname {
        ru: "Попов",
        latin: "popov",
    },
    Surname {
        ru: "Васильев",
        latin: "vasiliev",
    },
    Surname {
        ru: "Петров",
        latin: "petrov",
    },
    Surname {
        ru: "Соколов",
        latin: "sokolov",
    },
    Surname {
        ru: "Михайлов",
        latin: "mikhailov",
    },
    Surname {
        ru: "Новиков",
        latin: "novikov",
    },
    Surname {
        ru: "Фёдоров",
        latin: "fedorov",
    },
    Surname {
        ru: "Морозов",
        latin: "morozov",
    },
    Surname {
        ru: "Волков",
        latin: "volkov",
    },
    Surname {
        ru: "Алексеев",
        latin: "alekseev",
    },
    Surname {
        ru: "Лебедев",
        latin: "lebedev",
    },
    Surname {
        ru: "Семёнов",
        latin: "semenov",
    },
    Surname {
        ru: "Егоров",
        latin: "egorov",
    },
    Surname {
        ru: "Павлов",
        latin: "pavlov",
    },
    Surname {
        ru: "Козлов",
        latin: "kozlov",
    },
    Surname {
        ru: "Степанов",
        latin: "stepanov",
    },
    Surname {
        ru: "Николаев",
        latin: "nikolaev",
    },
    Surname {
        ru: "Орлов",
        latin: "orlov",
    },
    Surname {
        ru: "Захаров",
        latin: "zakharov",
    },
    Surname {
        ru: "Белов",
        latin: "belov",
    },
    Surname {
        ru: "Медведев",
        latin: "medvedev",
    },
    Surname {
        ru: "Баранов",
        latin: "baranov",
    },
    Surname {
        ru: "Киселёв",
        latin: "kiselev",
    },
    Surname {
        ru: "Максимов",
        latin: "maksimov",
    },
    Surname {
        ru: "Жуков",
        latin: "zhukov",
    },
    Surname {
        ru: "Крылов",
        latin: "krylov",
    },
    Surname {
        ru: "Комаров",
        latin: "komarov",
    },
    Surname {
        ru: "Тихомиров",
        latin: "tikhomirov",
    },
    Surname {
        ru: "Гусев",
        latin: "gusev",
    },
    Surname {
        ru: "Соловьёв",
        latin: "solovyov",
    },
    Surname {
        ru: "Быков",
        latin: "bykov",
    },
    Surname {
        ru: "Зайцев",
        latin: "zaitsev",
    },
    Surname {
        ru: "Тарасов",
        latin: "tarasov",
    },
    Surname {
        ru: "Карпов",
        latin: "karpov",
    },
    Surname {
        ru: "Григорьев",
        latin: "grigoriev",
    },
    Surname {
        ru: "Фролов",
        latin: "frolov",
    },
    Surname {
        ru: "Данилов",
        latin: "danilov",
    },
];

static OVERRIDE_POOL: OnceLock<RwLock<Option<Arc<NamePool>>>> = OnceLock::new();

fn override_lock() -> &'static RwLock<Option<Arc<NamePool>>> {
    OVERRIDE_POOL.get_or_init(|| RwLock::new(None))
}

fn parse_lines(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Replaces the built-in dictionaries with operator-supplied newline-delimited files.
pub fn load_name_files(
    first_path: impl AsRef<Path>,
    last_path: impl AsRef<Path>,
) -> Result<(), NamesError> {
    let f_path = first_path.as_ref();
    let l_path = last_path.as_ref();
    let f_raw = fs::read_to_string(f_path).map_err(|source| NamesError::Read {
        path: f_path.display().to_string(),
        source,
    })?;
    let first = parse_lines(&f_raw);
    if first.is_empty() {
        return Err(NamesError::EmptyDictionary(f_path.display().to_string()));
    }
    let l_raw = fs::read_to_string(l_path).map_err(|source| NamesError::Read {
        path: l_path.display().to_string(),
        source,
    })?;
    let last = parse_lines(&l_raw);
    if last.is_empty() {
        return Err(NamesError::EmptyDictionary(l_path.display().to_string()));
    }
    *override_lock().write() = Some(Arc::new(NamePool { first, last }));
    Ok(())
}

/// Clears any override dictionaries and reverts to the built-in gender-aware pool.
pub fn reset_name_files() {
    *override_lock().write() = None;
}

fn feminine_ru(s: &str) -> String {
    if s.ends_with("ов") || s.ends_with("ев") || s.ends_with("ёв") || s.ends_with("ин") {
        format!("{s}а")
    } else if let Some(stem) = s.strip_suffix("ий") {
        format!("{stem}ая")
    } else if let Some(stem) = s.strip_suffix("ой") {
        format!("{stem}ая")
    } else {
        s.to_owned()
    }
}

fn feminine_latin(s: &str) -> String {
    if s.ends_with("ov") || s.ends_with("ev") || s.ends_with("in") {
        format!("{s}a")
    } else {
        s.to_owned()
    }
}

/// Generates a realistic participant display name (matches Go `names.Generate()`).
pub fn generate() -> String {
    let mut rng = rand::thread_rng();
    if let Some(pool) = override_lock().read().clone() {
        let f = &pool.first[rng.gen_range(0..pool.first.len())];
        let l = &pool.last[rng.gen_range(0..pool.last.len())];
        return format!("{f} {l}");
    }

    let first = &FIRST_NAMES[rng.gen_range(0..FIRST_NAMES.len())];
    let last = &SURNAMES[rng.gen_range(0..SURNAMES.len())];
    let ru_last = if first.female {
        feminine_ru(last.ru)
    } else {
        last.ru.to_owned()
    };

    // Weighted realistic styles:
    // 70% "Имя Фамилия", 10% "Ник Ф.", 10% "Имя Фамил.", 10% latin "imya familiya"
    match rng.gen_range(0..10) {
        0..=6 => format!("{} {}", first.ru, ru_last),
        7 => {
            let initial = ru_last.chars().next().unwrap_or('А');
            format!("{} {}.", first.nick, initial)
        }
        8 => {
            let abbr: String = ru_last.chars().take(5).collect();
            format!("{} {}.", first.ru, abbr)
        }
        _ => {
            let lat_last = if first.female {
                feminine_latin(last.latin)
            } else {
                last.latin.to_owned()
            };
            format!("{} {}", first.latin, lat_last)
        }
    }
}

/// Top-level convenience alias matching Go `vks.DisplayName()`.
pub fn display_name() -> String {
    generate()
}
