//! СКЛЕЙКА КУСКОВ ПО СДВИГАМ — один закон на все протоколы, у которых приветствие не помещается в
//! один пакет.
//!
//! Предмет общий и встречается дважды по разным причинам: у QUIC `ClientHello` разложен по фреймам
//! `CRYPTO` и по нескольким `Initial`; у TLS поверх TCP — по нескольким сегментам, потому что
//! браузерное приветствие давно не влезает в один (GREASE, ALPN, `key_share`, десяток расширений —
//! полторы тысячи байт против пятисот у `curl`).
//!
//! # Дыра ОСТАНАВЛИВАЕТ склейку, а не заполняется
//!
//! Неполное приветствие лучше склеенного неверно, и разница не стилистическая: из неполного имя
//! просто не достанется, а из неверно склеенного достанется ЧУЖОЕ — цель будет опознана как другая.
//! Цена такой ошибки замерена в поле: продукт лечит по цели, и помеченный не тот адрес уводит в
//! обход посторонние разговоры, о которых не знает ничего.
//!
//! # Почему закон здесь, а не у каждого протокола свой
//!
//! Он и был у каждого свой: у QUIC — приватная склейка внутри модуля, у TLS поверх TCP — никакой,
//! оттого имя с живого браузерного трафика не поднималось ВОВСЕ. Две копии одного закона
//! расходятся молча; одна копия и два зовущих — нет.

use std::collections::BTreeMap;

/// # Склейка рождается один раз
///
/// Склеенное — состояние, а не пересчёт: склеенный от нуля префикс и куски за дырой, каждый байт
/// потока хранится один раз. Кусок кладётся за `O(len · log n)`; пересклеивать всё скопленное на
/// каждом куске значило платить квадратом от длины потока, и клиент LAN, шлющий сегменты по байту,
/// занимал прибор на часы (ревью nevod#389).
///
/// Сдвиг — адрес первого байта куска в потоке, от нуля. Куски могут прийти в любом порядке,
/// повторяться и ЛЕЧЬ ВНАХЛЁСТ: повторяя потерянное, отправитель вправе нарезать те же байты
/// заново (QUIC-клиент переповторяет `Initial` с другими границами фреймов `CRYPTO`). Кусок
/// внахлёст отдаёт только байты, которых ещё нет, — правило сниффа sing-box
/// (`common/sniff/quic.go`): байт, однажды положенный, окончателен. На честном потоке склеенное не
/// зависит от порядка прихода; где байты внахлёст расходятся (злонамеренная нарезка), побеждает
/// пришедший первым — как у приёмника, который не переписывает уже стоящие в очереди данные.
/// Переписывать склеенное задним числом значило бы снова платить квадратом.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spliced {
    glued: Vec<u8>,
    /// Куски за дырой по сдвигу — без перекрытий друг с другом и с префиксом.
    behind: BTreeMap<u64, Vec<u8>>,
    /// Байт в `behind` — счёт ведётся при вставке, а не пересчётом.
    held_behind: usize,
}

impl Spliced {
    /// Склеенное подряд от нуля.
    pub fn glued(&self) -> &[u8] {
        &self.glued
    }

    /// Сколько байт потока скоплено — каждый один раз: повтор и внахлёст не считаются.
    pub fn held(&self) -> usize {
        self.glued.len() + self.held_behind
    }

    /// За склеенным есть куски, отделённые дырой.
    pub fn holed(&self) -> bool {
        !self.behind.is_empty()
    }

    /// Положить кусок на его сдвиг: склеенное окончательно — от куска остаётся то, что за ним;
    /// лежащее за дырой тоже окончательно — остаток ложится в промежутки; ставшее встык уходит в
    /// склеенное.
    pub fn taken(self, at: u64, data: &[u8]) -> Spliced {
        let edge = self.glued.len() as u64;
        let end = at + data.len() as u64;
        match end <= edge {
            // Целиком уже лежит в склеенном — повтор.
            true => self,
            false => {
                let start = at.max(edge);
                self.behind_put(start, &data[(start - at) as usize..])
                    .absorbed()
            }
        }
    }

    /// Куски за дырой, вставшие встык с префиксом, — в префикс.
    fn absorbed(mut self) -> Spliced {
        while let Some(entry) = self
            .behind
            .first_entry()
            .filter(|entry| *entry.key() <= self.glued.len() as u64)
        {
            let (at, data) = entry.remove_entry();
            let edge = self.glued.len() as u64;
            self.held_behind -= data.len();
            let fresh = (edge - at) as usize;
            if fresh < data.len() {
                self.glued.extend_from_slice(&data[fresh..]);
            }
        }
        self
    }

    /// Кусок за дырой ложится только в промежутки между лежащими: лежащее окончательно. Лежащих,
    /// задетых куском, не больше, чем в нём байт, — цена вызова по его длине, а не по скопленному.
    fn behind_put(mut self, at: u64, data: &[u8]) -> Spliced {
        let end = at + data.len() as u64;
        let from = self
            .behind
            .range(..=at)
            .next_back()
            .map_or(at, |(start, _)| *start);
        let lying: Vec<(u64, u64)> = self
            .behind
            .range(from..end)
            .map(|(start, piece)| (*start, *start + piece.len() as u64))
            .filter(|(_, stop)| *stop > at)
            .collect();
        let (cursor, gaps) = lying.iter().fold(
            (at, Vec::new()),
            |(cursor, mut gaps): (u64, Vec<(u64, u64)>), (start, stop)| {
                if *start > cursor {
                    gaps.push((cursor, *start));
                }
                (cursor.max(*stop), gaps)
            },
        );
        let tail = (cursor < end).then_some((cursor, end));
        gaps.into_iter().chain(tail).for_each(|(start, stop)| {
            let piece = data[(start - at) as usize..(stop - at) as usize].to_vec();
            self.held_behind += piece.len();
            self.behind.insert(start, piece);
        });
        self
    }
}

/// Склеить куски по сдвигам, оборвав на первой дыре, — свёрткой [`Spliced`]: одно определение
/// склейки на всех зовущих.
pub fn by_offset(pieces: &[(u64, Vec<u8>)]) -> Vec<u8> {
    pieces
        .iter()
        .fold(Spliced::default(), |spliced, (at, data)| {
            spliced.taken(*at, data)
        })
        .glued
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Куски клеятся по СДВИГАМ, а не в порядке прихода: в сети порядок не обещан никем.
    #[test]
    fn pieces_are_glued_by_offset_not_by_arrival() {
        let backwards = vec![(6u64, b"second".to_vec()), (0u64, b"first-".to_vec())];
        assert_eq!(by_offset(&backwards), b"first-second".to_vec());
    }

    /// Дыра ОСТАНАВЛИВАЕТ склейку. Из неполного имя не достанется; из склеенного через дыру
    /// достанется ЧУЖОЕ — и это хуже, чем не знать имени вовсе.
    #[test]
    fn a_gap_stops_the_assembly() {
        let with_hole = vec![(0u64, b"aaa".to_vec()), (10u64, b"bbb".to_vec())];
        assert_eq!(by_offset(&with_hole), b"aaa".to_vec());
    }

    /// Повтор куска не удваивает поток: сдвиг тот же — место то же.
    #[test]
    fn a_repeated_piece_lands_where_it_belongs() {
        let twice = vec![
            (0u64, b"head".to_vec()),
            (0u64, b"head".to_vec()),
            (4u64, b"tail".to_vec()),
        ];
        assert_eq!(by_offset(&twice), b"headtail".to_vec());
    }

    /// Повтор, нарезанный заново, ложится внахлёст и отдаёт только новый хвост — так клиент QUIC
    /// переповторяет `Initial` (запись `quic_drop` корпуса: четыре повтора, четыре нарезки).
    #[test]
    fn a_rechopped_repeat_gives_only_its_new_tail() {
        let rechopped = vec![
            (0u64, b"abcd".to_vec()),
            (2u64, b"cdef".to_vec()),
            (6u64, b"gh".to_vec()),
            (4u64, b"ef".to_vec()),
        ];
        assert_eq!(by_offset(&rechopped), b"abcdefgh".to_vec());
    }

    /// Пустой вход — пустой выход, без паники: куски приходят с провода, и «ещё ничего» есть
    /// обычное состояние, а не ошибка.
    #[test]
    fn nothing_glued_is_nothing() {
        assert!(by_offset(&[]).is_empty());
    }

    /// НЕЗАВИСИМЫЙ ОРАКУЛ: прежняя склейка дословно — всё скопленное, упорядоченное по (сдвиг,
    /// приход), клеится заново. Квадратична, зато очевидна; новая обязана совпадать с ней.
    fn reference(pieces: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let ordered: BTreeMap<(u64, usize), &Vec<u8>> = pieces
            .iter()
            .enumerate()
            .map(|(arrival, (at, data))| ((*at, arrival), data))
            .collect();
        ordered
            .into_iter()
            .fold(Vec::new(), |acc, ((offset, _arrival), data)| {
                let at = offset as usize;
                match (at <= acc.len(), at + data.len() > acc.len()) {
                    (true, true) => {
                        let fresh = acc.len() - at;
                        acc.into_iter()
                            .chain(data[fresh..].iter().copied())
                            .collect()
                    }
                    (true, false) | (false, _) => acc,
                }
            })
    }

    /// Уникальные байты потока, покрытые кусками, — по определению, перебором позиций.
    fn covered(pieces: &[(u64, Vec<u8>)]) -> usize {
        pieces
            .iter()
            .flat_map(|(at, data)| (*at..*at + data.len() as u64).collect::<Vec<_>>())
            .collect::<std::collections::BTreeSet<u64>>()
            .len()
    }

    /// Детерминированный генератор кусков: сдвиги и длины вперемешку, повторы, внахлёст, байты
    /// повторов иногда ДРУГИЕ (злонамеренный внахлёст), дыры.
    fn generated(seed: u64, count: usize) -> Vec<(u64, Vec<u8>)> {
        std::iter::successors(Some(seed), |s| {
            Some(
                s.wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407),
            )
        })
        .skip(1)
        .take(count)
        .map(|r| {
            let at = (r >> 33) % 40;
            let len = 1 + (r >> 20) % 9;
            let liar = (r >> 10) % 5 == 0;
            let data = (at..at + len)
                .map(|p| match liar {
                    true => 0xEE,
                    false => p as u8,
                })
                .collect();
            (at, data)
        })
        .collect()
    }

    /// ОРАКУЛ СЕМАНТИКИ, по определению: каждая позиция потока берёт байт куска, пришедшего первым;
    /// склеенное — позиции подряд от нуля.
    fn first_wins(pieces: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let positions: BTreeMap<u64, u8> =
            pieces
                .iter()
                .fold(BTreeMap::new(), |mut positions, (at, data)| {
                    data.iter().enumerate().for_each(|(i, byte)| {
                        positions.entry(at + i as u64).or_insert(*byte);
                    });
                    positions
                });
        (0..).map_while(|p| positions.get(&p).copied()).collect()
    }

    /// ЗАКОН ЭКВИВАЛЕНТНОСТИ: на тысяче наборов (повторы, внахлёст, конфликтующие байты, дыры) — то
    /// же склеенное, что по определению «байт окончателен», а скоплено — ровно покрытое, каждый
    /// байт один раз; за склеенным есть куски ⇔ покрыто больше склеенного.
    #[test]
    fn the_spliced_state_is_first_arrival_wins() {
        (0..1000u64).for_each(|seed| {
            let pieces = generated(seed, 1 + (seed % 23) as usize);
            let spliced = pieces
                .iter()
                .fold(Spliced::default(), |s, (at, data)| s.taken(*at, data));
            assert_eq!(
                spliced.glued(),
                first_wins(&pieces).as_slice(),
                "seed {seed}"
            );
            assert_eq!(spliced.held(), covered(&pieces), "seed {seed}");
            assert_eq!(
                spliced.holed(),
                covered(&pieces) > spliced.glued().len(),
                "seed {seed}"
            );
        });
    }

    /// На ЧЕСТНОМ потоке (байт на позиции один при любой нарезке) — то же, что прежняя склейка, и
    /// склеенное не зависит от порядка прихода: в обратном порядке — то же.
    #[test]
    fn an_honest_stream_is_the_old_splice_in_any_order() {
        (0..500u64).for_each(|seed| {
            let honest: Vec<(u64, Vec<u8>)> = generated(seed, 1 + (seed % 23) as usize)
                .into_iter()
                .map(|(at, data)| (at, (at..at + data.len() as u64).map(|p| p as u8).collect()))
                .collect();
            let forward = by_offset(&honest);
            let backward = by_offset(&honest.iter().rev().cloned().collect::<Vec<_>>());
            assert_eq!(forward, reference(&honest), "seed {seed}");
            assert_eq!(forward, backward, "seed {seed}");
        });
    }

    /// ЗАКОН ПОВТОРА: кусок, положенный дважды, не меняет ни склеенного, ни скопленного.
    #[test]
    fn a_piece_twice_changes_nothing() {
        (0..200u64).for_each(|seed| {
            let pieces = generated(seed, 12);
            let once = pieces
                .iter()
                .fold(Spliced::default(), |s, (at, data)| s.taken(*at, data));
            let twice = pieces
                .iter()
                .chain(pieces.iter())
                .fold(Spliced::default(), |s, (at, data)| s.taken(*at, data));
            assert_eq!((once.glued(), once.held()), (twice.glued(), twice.held()));
        });
    }

    /// ЗАКОН СЛОЖНОСТИ: сто тысяч однобайтовых кусков в худшем порядке — от конца к началу, всё за
    /// дырой до последнего — кладутся за время, линейное по длине, а не квадратичное.
    #[test]
    fn a_hundred_thousand_bytes_backwards_cost_their_length() {
        let n = 100_000u64;
        let started = std::time::Instant::now();
        let spliced = (0..n)
            .rev()
            .fold(Spliced::default(), |s, at| s.taken(at, &[at as u8]));
        let spent = started.elapsed();
        assert_eq!(spliced.glued().len(), n as usize);
        assert!(!spliced.holed());
        assert!(spent < std::time::Duration::from_secs(2), "{spent:?}");
    }
}
