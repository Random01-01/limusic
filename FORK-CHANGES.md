# Limusic — Personal Security-Hardened Fork (`FORK-CHANGES.md`)

> Guia compacto de contexto para novas conversas (reduz leitura de código e consumo de tokens).

## 1. Visão Geral
- **Fork:** `https://github.com/Random01-01/limusic` (branch `master`)
- **Upstream:** `https://github.com/SimoHypers/limusic` (base marcada na tag `upstream-base-v1.5.0`, commit `43c74e92`)
- **Workspace local:** `c:\Users\viros\Downloads\Limusic`
- **Histórico de sessões:**
  - Auditoria de segurança inicial: `0776dd59-452f-4ddf-976a-d3e6987a954d`
  - Implementação do hardening e CI: `b41a6408-7413-4e33-8a18-09e922f3ed62`

## 2. Ambiente e Regras de CI
- **Local (Windows / PowerShell 5.1):** `git 2.56`, `node v26.13.1`, `npm.cmd`/`npx.cmd 11.20`, `python 3.14`.
- **Não instalados localmente:** `rustc`, `cargo`, `pnpm`, MSVC Build Tools, `gh` CLI — **compilação, `rustfmt`, `svelte-check` e testes rodam no GitHub Actions**.
- **Skills no workspace:** `.agents/skills/` (`security-core` + `rust-pro` de `rmyndharis/antigravity-skills`), ignoradas via `.git/info/exclude` (nunca comitar).
- **Restrições obrigatórias de CI (`checks.yml`):**
  1. `cargo fmt --all --check` usando `rustfmt.toml` (`max_width = 100`, `use_small_heuristics = "Max"`).
  2. Não alterar `ui/package.json` sem atualizar `ui/pnpm-lock.yaml` (`--frozen-lockfile`).
  3. Não adicionar novas DLLs de carga estática fora de `.github/windows-exe-imports.txt`.

## 3. Mapa das Alterações Aplicadas

| Área | Arquivos | O que mudou |
| :--- | :--- | :--- |
| **1. DPAPI em repouso** | `src-tauri/src/secrets.rs` (novo), `src-tauri/src/db.rs`, `src-tauri/src/lib.rs` | Criptografa via Win32 FFI (`crypt32`/`kernel32`, `CryptProtectData`/`CryptUnprotectData`, prefixo `dpapi:v1:`) todas as 9 chaves sensíveis (`session_cookie`, `limusic_token`, `device_link`, `lastfm_session_key`, `listenbrainz_token`, `account_json`, `selected_identity_json`, `data_sync_id`, `visitor_data`) e colunas equivalentes em `accounts`. Inclui `migrate_secrets_at_rest` para bancos antigos e testes Windows. |
| **2. Higiene de sessão** | `src-tauri/src/session.rs`, `src-tauri/src/state.rs`, `src-tauri/src/commands.rs`, `src-tauri/src/lib.rs` | `sign_out` remove a conta ativa de `accounts` e limpa cookies Google/YouTube da `EBWebView`. Após login, a sessão persistente da WebView é apagada por padrão (opt-in via `keep_login_webview_session`). Inclui modo opcional `ephemeral_session` (somente em RAM: não grava cookie/identidade/visitorData no SQLite e purga credenciais ao ativar ou iniciar). |
| **3. Auto-updater desativado** | `src-tauri/tauri.conf.json`, `src-tauri/capabilities/default.json`, `src-tauri/Cargo.toml`, `src-tauri/src/lib.rs`, `src-tauri/src/commands.rs`, `ui/src/lib/updater.svelte.ts` | Removido `tauri-plugin-updater`, `createUpdaterArtifacts: false`, `can_self_update` -> `false`, `check_beta_update` -> `Ok(None)`, UI `updater.svelte.ts` sem rede e URLs apontadas para `Random01-01/limusic`. |
| **4. Privacidade nas letras** | `src-tauri/src/lyrics.rs`, `src-tauri/src/commands.rs` | Apenas `youtube` ativo por padrão em `provider_order`; `lyrics.limusic.app`, NetEase, QQ, Kugou, Unison, LyricsPlus, Lrc.Red e LRCLIB exigem opt-in. `send_hint` bloqueado por padrão (`lyrics_send_hints`). |
| **5. CSP restritiva na UI** | `ui/src/app.html` | `<meta http-equiv="Content-Security-Policy">` restritiva (bloqueia scripts externos/`eval`/`<object>`/`form-action` e egress direto da WebView). `tauri.conf.json` mantém `"csp": null` para a WebView oculta `limusicharness://`. |
| **6. Registro de cifras** | `src-tauri/src/cipher/config.rs`, `src-tauri/src/lib.rs`, `src-tauri/src/commands.rs` | Toggle `cipher_remote_registry` (default `true`), timeout de 15s e teto de 512 KiB ao baixar de `faraday`/`zemer-cipher`. |
| **7. Build pessoal Windows** | `.github/workflows/windows-personal-build.yml` (novo) | Workflow `workflow_dispatch` (`permissions: contents: read`), sem precisar de `TAURI_SIGNING_PRIVATE_KEY`, gera artefato `limusic-personal-windows-x64` (`*-setup.exe` + `SHA256SUMS.txt`). |
| **8. Auditoria de dependências (CI)** | `.github/workflows/security-audit.yml` (novo), `.github/workflows/windows-personal-build.yml` | Auditoria semanal e por alteração de lockfile (`cargo audit` + `pnpm audit --audit-level=high`), além de checksum `SHA256SUMS.txt` anexado ao instalador Windows. |
| **9. Fase 3 (Diagnóstico e módulos)** | `src-tauri/src/diagnostics.rs`, `src-tauri/src/listenbrainz.rs` | Redação reforçada em `diagnostics.rs` (`dpapi:v*:`, `Bearer`/`Token`, e-mails, chaves secretas e paths Windows com `/`). Auditoria de `discord.rs`, `listentogether/mod.rs`, `lastfm.rs`, `devicelink.rs`, `karaoke_runtime.rs`, `karaoke_model.rs`, `tauri.conf.json` e `capabilities/default.json` confirmando opt-in estrito, verificação SHA-256 e `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`, além de validação de `username` em `listenbrainz.rs`. |

## 4. Novas chaves em `UI_SETTINGS` (`src-tauri/src/commands.rs`, 38 itens)
- `keep_login_webview_session` (default off — manter sessão Google na `EBWebView` após login)
- `ephemeral_session` (default off — manter sessão Google somente em RAM, sem gravar no `limusic.sqlite`)
- `lyrics_send_hints` (default off — enviar hints de letras para `lyrics.limusic.app`)
- `cipher_remote_registry` (default on — atualizar tabela de cifras de `faraday`/`zemer-cipher`)

## 5. Verificação e Comandos Úteis
- **CI validado:** no commit `242491e1` (run `47573611942`), `rustfmt`, `ui`, `macos` e `test` (`cargo test --all` Linux) passaram; no commit `7c7d4e98` (run `47572542362`), `windows` (MSVC + DPAPI + import table) passou. Nota: o teste do upstream `crates/player` (`transition_tests::manual_crossfade_survives_a_second_skip`) pode falhar esporadicamente no CI por timeout de timing (`timed out: second fade`) sob carga paralela — basta usar **Re-run failed jobs**.
- **Gerar instalador `.exe`:** GitHub → **Actions** → **Windows personal build** → **Run workflow** → baixar artefato `limusic-personal-windows-x64`.
- **Atualizar com o upstream (`SimoHypers/limusic`):**
  ```powershell
  git fetch upstream
  git rebase --onto upstream/master upstream-base-v1.5.0
  ```

## 6. Riscos Residuais (Estruturais)
- Acesso à API InnerTube sem anúncios continua fora dos Termos de Serviço do YouTube (recomendado usar sem login ou com conta Google secundária).
- Executáveis gerados no GitHub Actions não possuem certificado Authenticode pago (SmartScreen pode alertar na primeira execução).
- DPAPI protege contra roubo offline do `limusic.sqlite`, mas não impede leitura por malware executando sob o mesmo usuário Windows.

## 7. Roadmap / Próximos Passos
- **Fase 1 (Próximo passo recomendado):** Gerar e testar o instalador via **Actions → Windows personal build** (smoke test de CSP em `ui/src/app.html`, registros `dpapi:v1:` no `limusic.sqlite`, limpeza da `EBWebView` no `sign_out` e letras apenas via `youtube` por padrão).
- **Fase 2 (Concluída):** `.github/workflows/security-audit.yml` (`cargo audit` + `pnpm audit --audit-level=high`) e `SHA256SUMS.txt` no artefato Windows. *(Opcional futuro: espelhar `libmpv-2` no próprio fork e auditar verificação de hash em `karaoke_runtime.rs`.)*
- **Fase 3 (Concluída):** Metadados de conta (`account_json`, `selected_identity_json`, `data_sync_id`, `visitor_data`) protegidos via DPAPI, modo `ephemeral_session` em RAM, redação reforçada em `src-tauri/src/diagnostics.rs` e auditoria concluída de `listentogether`, `discord.rs`, scrobblers (`lastfm.rs`/`listenbrainz.rs`), `devicelink.rs`, `karaoke_runtime.rs`, `tauri.conf.json` e `capabilities/default.json`.
- **Fase 4 (Ergonomia e manutenção):** Toggles opcionais na UI de Configurações para as novas chaves e rotina de `git rebase` com `SimoHypers/limusic`.
