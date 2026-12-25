//! Что машина поддерживает — до касания, а не после (nevod#391, решение владельца: известное
//! «не поддерживаем» — точка отказа с понятной причиной, а не молчаливо неработающее правило).

/// Возможность ядра, которой пользуется примитив, и с какой версии она есть.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Таблица, умирающая с сокетом-владельцем (`NFT_TABLE_F_OWNER`) — 5.12.
    OwnedTable,
    /// `socket cgroupv2 level` — 5.13.
    SocketCgroup,
    /// Снятие элемента, которого нет, — не ошибка (`NFT_MSG_DESTROYSETELEM`) — 6.3.
    DestroySetElem,
}

impl Need {
    pub fn since(self) -> Kernel {
        match self {
            Need::OwnedTable => Kernel {
                major: 5,
                minor: 12,
            },
            Need::SocketCgroup => Kernel {
                major: 5,
                minor: 13,
            },
            Need::DestroySetElem => Kernel { major: 6, minor: 3 },
        }
    }
}

/// Версия ядра — две первые цифры выпуска.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Kernel {
    pub major: u32,
    pub minor: u32,
}

/// Почему возможность недоступна.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unsupported {
    /// Ядро старше той версии, где возможность появилась.
    Kernel { need: Need, has: Kernel },
    /// Выпуск ядра не читается как версия — его словами.
    Unreadable(String),
    /// 32-битное ядро: id cgroup несёт поколение в старших 32 битах (`kernfs`), а номер узла из
    /// `stat` — только младшие; правило по cgroup молчало бы.
    NarrowCgroupId,
}

/// Версия из выпуска (`/proc/sys/kernel/osrelease`, `6.8.0-149-generic`).
pub fn kernel(release: &str) -> Result<Kernel, Unsupported> {
    let release = release.trim();
    let numbers: Vec<u32> = release
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .take(2)
        .filter_map(|part| part.parse().ok())
        .collect();
    match numbers.as_slice() {
        [major, minor] => Ok(Kernel {
            major: *major,
            minor: *minor,
        }),
        [] | [_] | [_, _, _, ..] => Err(Unsupported::Unreadable(release.to_owned())),
    }
}

/// Есть ли возможность у этого ядра.
pub fn supports(has: Kernel, need: Need) -> Result<(), Unsupported> {
    match has >= need.since() {
        true => Ok(()),
        false => Err(Unsupported::Kernel { need, has }),
    }
}

/// Сопоставим ли id cgroup с номером узла из `stat` при этой разрядности ядра.
pub fn cgroup_ids(kernel_bits: u32) -> Result<(), Unsupported> {
    match kernel_bits >= 64 {
        true => Ok(()),
        false => Err(Unsupported::NarrowCgroupId),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Выпуск читается до двух цифр; станция 25.12 — 6.8.
    #[test]
    fn a_release_reads_as_a_version() {
        assert_eq!(
            kernel("6.8.0-149-generic\n"),
            Ok(Kernel { major: 6, minor: 8 })
        );
        assert_eq!(
            kernel("5.10.176"),
            Ok(Kernel {
                major: 5,
                minor: 10
            })
        );
        assert!(matches!(kernel("unknown"), Err(Unsupported::Unreadable(_))));
    }

    /// Отказ — с причиной: что нужно, с какой версии и что есть.
    #[test]
    fn an_old_kernel_is_refused_with_its_reason() {
        let old = Kernel {
            major: 5,
            minor: 10,
        };
        assert_eq!(
            supports(old, Need::OwnedTable),
            Err(Unsupported::Kernel {
                need: Need::OwnedTable,
                has: old
            })
        );
        let edge = Kernel {
            major: 5,
            minor: 12,
        };
        assert_eq!(supports(edge, Need::OwnedTable), Ok(()));
        assert!(supports(edge, Need::SocketCgroup).is_err());
        assert_eq!(
            supports(Kernel { major: 6, minor: 0 }, Need::SocketCgroup),
            Ok(())
        );
        assert_eq!(cgroup_ids(32), Err(Unsupported::NarrowCgroupId));
        assert_eq!(cgroup_ids(64), Ok(()));
    }
}
