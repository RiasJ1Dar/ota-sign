**Українська** · [English](README.en.md)

# ota-sign

Відкритий інкрементний OTA-формат: Ed25519-підписаний маніфест і
content-addressed блоби за SHA-512. Репозиторій містить CLI для автора релізу та
Rust-бібліотеку для вбудовування в застосунок.

Ідея походить від `szi-as-ota`: передавати лише змінені файли. Формат навмисно
прозорий. Конфіденційності й обфускації немає; автентичність дає підпис,
цілісність кожного файла перевіряється за SHA-512, а підписаний лічильник
релізів (`sequence`) не дає підсунути клієнтові старий реліз.

**Чому не готове рішення.** [TUF](https://theupdateframework.io/) (у Rust —
`tough`) закриває більше загроз — ротацію й поріг ключів, ролі — але потребує
кількох ролей, метаданих і процедур. `self_update` та подібні завантажують
цілий архів із GitHub Releases. `ota-sign` — середина: один ключ, один
маніфест, статичний хостинг будь-де (Git-репозиторій, Pages, флешка),
докачування лише змінених файлів, захист від відкату й (за бажанням) від
«заморожування». Якщо потрібна ротація ключів — беріть TUF.

## Встановлення

Бібліотека (за замовчуванням з feature `http` для `apply_from_url`):

```toml
[dependencies]
ota-sign = "0.2"
# без HTTP-клієнта, лише apply_from_dir:
# ota-sign = { version = "0.2", default-features = false }
```

CLI (feature `cli`):

```bash
cargo install ota-sign --features cli
# або з клону:
git clone https://github.com/RiasJ1Dar/ota-sign.git
cd ota-sign
cargo install --path . --features cli
```

| Feature | За замовчуванням | Що дає |
|---|---|---|
| `http` | так | `apply_from_url` і команда `apply-url` (через `ureq`) |
| `cli` | ні | бінарник `ota-sign` (через `clap`) |

## Перший канал оновлень

Згенеруй пару ключів один раз:

```bash
ota-sign keygen ./keys/release
```

Команда створить `release.secret` і `release.public` і ніколи не перезапише
наявні файли. Секретний ключ залишається лише в середовищі публікації;
`*.secret` не можна додавати в Git. Публічний ключ постачається разом із
клієнтом.

Опублікуй вміст `dist/`:

```bash
ota-sign publish \
  --source ./dist \
  --out ./channel \
  --app MyApp \
  --version 1.2.0 \
  --sequence 7 \
  --secret ./keys/release.secret
```

`--sequence` — номер релізу, що лише зростає; публікація з номером, не більшим
за той, що вже лежить у `--out`, відхиляється. Необов'язковий `--expires-at
<unix-секунди>` задає строк дії маніфесту.

Результат:

```text
channel/
├── manifest.json
├── manifest.sig
└── blobs/
    └── <sha512>.bin
```

Файли з однаковим вмістом посилаються на один blob. Приховані файли й теки,
ім'я яких починається з крапки, під час публікації пропускаються. Тека `--out`
не може лежати всередині `--source`.

## Застосування оновлення

Локальний канал:

```bash
ota-sign apply \
  --channel ./channel \
  --install ./app \
  --public ./keys/release.public \
  --app MyApp
```

Статичний HTTP, GitHub Raw або Pages:

```bash
ota-sign apply-url \
  --base https://raw.githubusercontent.com/You/my-ota/main \
  --install ./app \
  --public ./keys/release.public
```

Клієнт спочатку перевіряє підпис маніфесту, потім політику (див. нижче). Для
кожного запису він пропускає локальний файл із правильним SHA-512, інакше
отримує blob, перевіряє його хеш і замінює файл через тимчасовий
`<ім'я>.ota-tmp`. Лише коли всі файли на місці, записується стан
`<install>/.ota-sign-state.json` (або `--state ФАЙЛ`). Перерване застосування
можна просто повторити: готові файли пропускаються.

Файли, яких немає в маніфесті, не видаляються. Це формат доставки й
матеріалізації, а не повна синхронізація теки.

## Захист від відкату й модель загроз

Нападник контролює канал доставки (HTTP-сервер, дзеркало, флешку), але не має
секретного ключа й не може писати в теку встановлення.

- **Підміна** маніфесту чи blob — відхиляється (підпис і SHA-512).
- **Відкат** (старий, але чесно підписаний реліз) — маніфест несе підписаний
  `sequence`; клієнт пам'ятає останній застосований і відхиляє менший. Інший
  маніфест із тим самим `sequence` теж відхиляється. `--min-sequence` /
  `ApplyOptions::min_sequence` — додаткова нижня межа від хоста.
- **Mix-and-match** (файли з різних релізів) — неможливий: усі файли
  перелічено в одному підписаному маніфесті; `app` прив'язується до стану, тож
  маніфест іншого застосунку з тим самим ключем не пройде.
- **Заморожування** (вічно віддавати останній маніфест) — лише якщо автор
  ставить `--expires-at` і вчасно перепідписує; залежить від годинника
  клієнта. Без строку дії не виявляється.
- **Не покрито:** компрометацію ключа (немає ротації), локального нападника з
  правом запису в теку встановлення чи стану, конфіденційність.

### Сумісність із форматом 2

Маніфести ota-sign 0.1.x (формат 2) не мають `sequence`. Клієнт відхиляє їх,
доки явно не ввімкнено `--allow-legacy-format2` /
`ApplyOptions::allow_legacy_format2(true)`; тоді вони вважаються номером 0
(без захисту від відкату) і відхиляються після першого маніфесту формату 3.
Краще перепублікувати канал із `--sequence 1`.

## Команди

| Команда | Призначення |
|---|---|
| `keygen PREFIX` | Створити `PREFIX.secret` і `PREFIX.public` у hex |
| `publish --source DIR --out DIR --app ID --version VER --sequence N [--expires-at T] --secret PATH` | Побудувати й підписати канал |
| `apply --channel DIR --install DIR --public PATH [--state F] [--min-sequence N] [--app ID] [--allow-legacy-format2]` | Перевірити й застосувати локальний канал |
| `apply-url --base URL --install DIR --public PATH [ті самі прапорці]` | Завантажити й застосувати HTTP(S)-канал |

`apply` та `apply-url` друкують версію, `sequence`, кількість оновлених і
пропущених файлів.

## У коді хоста

```rust
use ota_sign::{apply_from_url, parse_public_key, ApplyOptions};
use std::path::Path;

let public = parse_public_key(include_str!("../keys/release.public"))?;
let report = apply_from_url(
    "https://example.com/channel",
    Path::new("./app"),
    &public,
    &ApplyOptions::new().expected_app("MyApp"),
)?;

println!(
    "version {} (#{}), updated {}, skipped {}",
    report.version, report.sequence, report.updated, report.skipped
);
```

Публічний API також містить `apply_from_dir`, `publish_dir` +
`PublishOptions`, `generate_keypair`, `read_state`, `Manifest`, `FileEntry` і
функції завантаження ключів. Повний приклад публікації й застосування:
`cargo run --example round_trip`.

## Формат і гарантії

Повний опис: [docs/format.md](docs/format.md).

- `manifest.sig` — Ed25519-підпис сирих байтів `manifest.json`;
- шляхи в маніфесті відносні, з роздільником `/`, без порожніх компонентів,
  `.`, `..`, `\` і `:`;
- назва blob — lowercase SHA-512 його відкритого вмісту;
- перед записом клієнт перевіряє і підпис, і хеш;
- блоби не шифруються;
- формат каналу не виконує Windows Authenticode-підписування бінарників.

Разом із [desktop-remote-kit](https://github.com/RiasJ1Dar/desktop-remote-kit):
kit перевіряє, чи є новий GitHub Release, а `ota-sign` доставляє його файли.
[kit-packager](https://github.com/RiasJ1Dar/kit-packager) автоматизує build,
publish і GitHub Release.

## Розробка

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

## Ліцензія

MIT
