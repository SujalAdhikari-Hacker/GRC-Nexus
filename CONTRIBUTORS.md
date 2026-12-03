# Contributors

Thank you to everyone who has contributed to **GRC Nexus**.

## Lead Developer

- **Sujal Adhikari**
- GitHub: [@SujalAdhikari-Hacker](https://github.com/SujalAdhikari-Hacker)
- Role: Founder, Architect, Lead Developer
- Contributions:
  - Full-stack architecture (Django 5.2 backend, Bootstrap/HTMX UI, Chart.js, WeasyPrint, FastAPI Hybrid-RAG AI Co-Pilot)
  - Data model & security engineering (14 Django apps, PostgreSQL `FORCE ROW LEVEL SECURITY`, 615 automated tests)
  - Multi-scanner ingestion, cascade correlation, and multiplicative residual risk engine
  - 5-tier multi-tenant RBAC, isolated Organization Django Base (`/org-admin/db/`), object-level permissions (`django-guardian`), and forensic audit trail
  - Executive PDF report packs with embedded charts and threat intelligence feeds (MITRE ATT&CK, NVD, CISA KEV, EPSS)
  - GRC Nexus brand identity and design system

## Contributing

Contributions, bug reports, and pull requests are welcome!

## How to contribute

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Add or update automated tests (`python manage.py test --noinput`)
4. Verify repository hygiene (`python scripts/scan_secrets.py`)
5. Commit your changes (`git commit -m 'Add some feature'`)
6. Push to the branch (`git push origin feature/your-feature`)
7. Open a Pull Request

All contributions are reviewed for:
- Code quality and consistency
- Security & tenant-isolation adherence (`core/mixins.py` + PostgreSQL RLS)
- Test coverage
- Documentation updates
