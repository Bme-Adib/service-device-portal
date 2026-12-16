# Enterprise Device, Inventory & Service Portal

**An open-source web application for managing company devices, stock inventory, spare parts, customer assets, maintenance schedules, and Technical Service Reports (TSR).**

Developed and maintained by **[Ghannams Academy](https://ghannamsacademy.com/)** · Support: [support@ghannamsacademy.com](mailto:support@ghannamsacademy.com)

---

## Overview

Built for engineering teams, medical & technical service providers, and operations departments, this portal provides end-to-end asset lifecycle tracking—from stock intake and shelf placement to client delivery, preventive maintenance, spare part consumption, and signed Technical Service Report (TSR) PDFs.

With built-in **White-Label** support, any organization can customize the portal's brand name, legal company name, TSR header address, logo, and theme color directly from the UI.

---

## Key Features

### 1. Devices, Inventory & Traceability
- **Inventory vs. Deployed Devices**: Track stock units by **Stock Location** and **Shelf Number**; moving a device to sold/delivered automatically transfers it to **Devices** and clears its shelf number.
- **Linked / Sub-Devices**: Link child or accessory units under a parent device and inspect nested sub-devices inside each device card.
- **Returned Items Workflow**: Admins and Super Admins can process device returns back into inventory with a mandatory return reason.
- **Smart Filtering & Views**: Filter by Purchased Date (`This Year`, `Past Year`, `Last 30/60/90/180 Days`, or custom range), Device Category (MD / Non-MD), Status, Brand, and Client. Switch between **Table View** and **Card View** on desktop and mobile.
- **Device & Model Photos**: Attach photos directly to devices and inherit shared model-level reference images.

### 2. Technical Service Reports (TSR)
- **Multi-Device Service Reports**: Search and attach multiple devices (by brand, model, serial number, or client) to a single TSR.
- **Service Types**: `PPM`, `Breakdown`, `Installation`, `Inspection`, or `Other` (custom description).
- **Automated PDF Generation**: Background-threaded PDF generation using headless Chromium (`Playwright`) featuring company logo, customizable header/address, multi-page text expansion, `Page X/Y` footers, photo attachments, technician signature, and company stamp.
- **Signed TSR Tracking**: Upload customer-signed TSR scans; unsigned reports display an orange **Not Signed** badge and filter (`All`, `Signed`, `Not Signed`). Uploading a signed copy locks editing and serves the signed file for download.
- **Contractor Approval Flow**: External contractors can create and edit `Pending` TSRs for assigned clients/devices and save a reusable signature; Admins/Users review and approve them with an assigned stamp.

### 3. Spare Parts Management
- Divided into **Inventory** and **Used & Sold**, tracking part name, compatible device, quantity, price, stock location, shelf number, serial number, type (`Electronic`, `Electric`, `Mechanic`), description, and photos.

### 4. Clients & Maintenance Schedule
- **Clients Directory**: Manage `B2B` and `B2C` clients with filtering, contact persons, and card/table views.
- **Maintenance Schedule**: Prompts for the next service date (`6 Months`, `1 Year`, or custom) on every new TSR and lists upcoming services ordered nearest to today.

### 5. Brands, Models & PDF Document Library
- **Brands & Docs Tab**: Dedicated page displaying brands, nested models, item codes, and model reference images.
- **Brand & Model PDFs**: Upload separate PDF manuals, datasheets, and specifications per brand and per model with inline viewing and download.
- **Granular Permissions**: `super_admin`, `admin`, and `user` can upload PDFs; only `super_admin` and `admin` can delete them.

### 6. Role-Based Access Control (RBAC)
- **`super_admin`**: Full system control, user & stamp management, unified CSV import/export, Activity Logs, and White-Label configuration.
- **`admin`**: Manage users (excluding `super_admin`; `super_admin` accounts display as `Admin`), brands/models, stock locations, returns, TSR approvals, and Activity Logs.
- **`user`**: Day-to-day operations across devices, inventory, spare parts, clients, TSRs, and Brand/Model PDF uploads.
- **`client`**: Read-only portal scoped to one or multiple linked client accounts across devices, maintenance schedules, and TSRs.
- **`contractor`**: Scoped to assigned clients and devices; can submit `Pending` TSRs and store a reusable signature.

### 7. Exports, Audit Logs & White-Labeling
- **Filter-Aware PDF Exports**: Export landscape PDF reports for Devices, Inventory, Spare Parts, and TSRs with timestamped filenames and `Page X/Y` footers.
- **CSV Export & Unified Import**: Export individual modules or a unified Devices + Clients CSV for bulk cleanup and re-import (`super_admin`).
- **Activity Logs**: Full audit trail logging user, role, timestamp, IP address, category, action, and target across all modules, with search/date/category filters and CSV export.
- **White-Label Option**: Customize brand name, company legal name, TSR header address, primary light-mode & PDF color (dark mode uses a high-contrast dark theme), and logo from Settings.

---

## Architecture

| Service | Role | Stack | Port |
| --- | --- | --- | --- |
| `dashboard` | Frontend & Reverse Proxy | `nginx:alpine` | `8080` |
| `tsr-service` | Backend API & PDF Engine | Python 3.12, FastAPI, Uvicorn, Playwright, WeasyPrint | internal `5000` |
| `postgrest` | Auto-generated REST API | `postgrest/postgrest` | `127.0.0.1:3000` |
| `postgres` | Relational Database | `postgres:16-alpine` | `5432` |

```
.
├── assets/                 # Default logo, stamps & uploaded media
├── dashboard/              # Frontend SPA, sign-in page, TSR template & Nginx config
│   ├── index.html          # Main application UI
│   ├── login.html          # Sign-in page
│   ├── tsr.html            # Printable / PDF TSR layout
│   └── nginx.conf          # Auth-gated reverse proxy & static routes
├── database/
│   ├── docker-compose.yml  # Multi-container stack definition
│   ├── .env.example        # Environment variable template
│   ├── schema.sql          # Full PostgreSQL schema & permissions
│   ├── init/               # Initial DB bootstrap scripts
│   └── import_csv.py       # Bulk CSV import helper
└── tsr_service/
    ├── Dockerfile          # FastAPI + Playwright Chromium + WeasyPrint image
    └── app.py              # Auth, PDF generation, uploads, CSV, audit logs & white-label API
```

---

## Quick Start

### 1. Clone the Repository
```bash
git clone <your-repo-url>
cd tsr
```

### 2. Configure Environment
```bash
cd database
cp .env.example .env
# Edit .env and set your PostgreSQL user, password, and database name
```

### 3. Build & Start with Docker Compose
```bash
cd database
docker compose up -d --build
```

### 4. Apply Database Schema (Fresh Install)
```bash
cd database
docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < schema.sql
```

### 5. Access the Portal
Open `http://localhost:8080` in your browser.

---

## Contributing & Support

Contributions, issues, and feature requests are welcome!
- **Organization**: [Ghannams Academy](https://ghannamsacademy.com/)
- **Support Email**: [support@ghannamsacademy.com](mailto:support@ghannamsacademy.com)

---

## License

Open Source — Released by **Ghannams Academy** ([https://ghannamsacademy.com/](https://ghannamsacademy.com/)).
