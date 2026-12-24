# Política de Segurança (Security Policy)

## Versões Suportadas

| Versão | Suporte de Segurança |
| :--- | :--- |
| `0.2.x` (branch `main`) | Suportada |
| `<= 0.1.x` | Não suportada (atualize para a versão mais recente) |

## Divulgação Responsável (Responsible Disclosure)

Se você descobrir uma vulnerabilidade de segurança no **SecSentinel**, **não abra uma issue pública**.

Utilize exclusivamente o canal privado de **GitHub Security Advisories** do repositório:
`https://github.com/RafaelSantanaM/sec-sentinel/security/advisories/new`

Ao reportar, inclua quando possível:
- Descrição do problema e impacto estimado (ex.: bypass SSRF, ReDoS, vazamento de segredo sem redação, BOLA/IDOR, bypass de baseline).
- Passos mínimos de reprodução ou payload sanitizado (nunca envie credenciais reais).
- Versão/commit afetado e ambiente (API, Worker Celery, CLI offline, manifests Kubernetes).

Buscamos acusar recebimento e iniciar triagem técnica em até **5 dias úteis**, priorizando falhas críticas com exploração prática ou bypass de controles centrais.

## Garantias de Arquitetura e Modelo de Ameaça

O SecSentinel adota defesa em profundidade em múltiplas camadas:

- **Anti-SSRF & Anti-DNS Rebinding:** validação compartilhada (`scanners/network.py`) bloqueando loopback, RFC1918, link-local/metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), sufixos internos e IPv6 embutidos, além de IP pinning no Mini-DAST e `NetworkPolicy` zero-trust em `k8s/networkpolicy.yaml`.
- **Zero-Trust Redaction:** credenciais detectadas em código, URIs e headers passam por redação antes de compor `RawFinding`, evitando que logs, CLI ou banco virem repositórios de segredos.
- **Anti-ReDoS & Limites de Entrada:** quantificadores regex limitados, leitura de arquivos e respostas HTTP limitada por streaming (`512 KiB` em arquivos/OSV, `64 KiB` em respostas DAST), rejeição de compressão HTTP comprimida e sanitização de `\x00` antes da persistência.
- **Offline por Padrão:** `scan-dir` não segue symlinks/reparse points, não exige `.env` nem banco/Redis e só consulta `api.osv.dev` com a flag explícita `--check-osv`.
- **Fail-Closed:** `Settings.ENVIRONMENT` obrigatório, `seed.py` restrito a `development`/`testing`, baseline `.secsentinel-ignore.json` com expiração obrigatória e `downgrade()` de migrações Alembic com guarda contra perda silenciosa de dados.
