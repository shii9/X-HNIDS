const SNIPPETS = {
  local: `git clone https://github.com/shii9/X-HNIDS.git
cd X-HNIDS
cp .env.example .env
pip install -r backend/requirements.txt
python -m alembic -c backend/alembic.ini upgrade head
uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8001`,
  docker: `git clone https://github.com/shii9/X-HNIDS.git
cd X-HNIDS
cp .env.example .env
docker compose up --build`,
  tests: `python scripts/validate_structure.py
python -m pytest backend/tests -q
cd frontend && npm run build`,
};

// Theme toggle (persisted)
const rootEl = document.documentElement;
const themeToggle = document.getElementById("themeToggle");
const savedTheme = localStorage.getItem("xhnids-site-theme");
if (savedTheme === "dark" || savedTheme === "light") {
  rootEl.setAttribute("data-theme", savedTheme);
}

themeToggle?.addEventListener("click", () => {
  const next = rootEl.getAttribute("data-theme") === "dark" ? "light" : "dark";
  rootEl.setAttribute("data-theme", next);
  localStorage.setItem("xhnids-site-theme", next);
});

// Mobile menu
const menuToggle = document.getElementById("menuToggle");
const navLinks = document.getElementById("navLinks");

if (menuToggle && navLinks) {
  menuToggle.addEventListener("click", () => {
    const isOpen = navLinks.classList.toggle("open");
    menuToggle.setAttribute("aria-expanded", String(isOpen));
  });
  navLinks.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => {
      navLinks.classList.remove("open");
      menuToggle.setAttribute("aria-expanded", "false");
    });
  });
}

// Scroll-spy active nav highlight
const navAnchors = Array.from(document.querySelectorAll(".nav-links a[data-section]"));
const sections = navAnchors
  .map((a) => document.getElementById(a.dataset.section || ""))
  .filter(Boolean);

if ("IntersectionObserver" in window && sections.length > 0) {
  const observer = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          const id = entry.target.id;
          navAnchors.forEach((a) => {
            a.classList.toggle("active", a.dataset.section === id);
          });
        }
      });
    },
    { rootMargin: "-35% 0px -55% 0px" }
  );
  sections.forEach((sec) => observer.observe(sec));
}

// Architecture level filter pills
const filterPills = document.querySelectorAll(".filter-pill");
const levelRows = document.querySelectorAll("#levelsTableBody tr");

filterPills.forEach((pill) => {
  pill.addEventListener("click", () => {
    filterPills.forEach((p) => p.classList.remove("active"));
    pill.classList.add("active");
    const group = pill.dataset.levelGroup || "all";
    levelRows.forEach((row) => {
      const show = group === "all" || row.dataset.group === group;
      row.classList.toggle("hidden-row", !show);
    });
  });
});

// Inline Live Console iframe loader
const loadIframeBtn = document.getElementById("loadIframeBtn");
const consoleBody = document.getElementById("consolePreviewBody");

loadIframeBtn?.addEventListener("click", () => {
  if (!consoleBody) return;
  consoleBody.innerHTML = `<iframe class="console-iframe" src="https://shii9.github.io/X-HNIDS/" title="X-HNIDS Live SOC Console" loading="lazy"></iframe>`;
});

// Quick Start tabs & copy
const codeBlock = document.getElementById("codeBlock");
const copyBtn = document.getElementById("copyCmd");
let activeTab = "local";

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    activeTab = btn.dataset.tab || "local";
    if (codeBlock) {
      codeBlock.innerHTML = `<code>${SNIPPETS[activeTab]}</code>`;
    }
  });
});

copyBtn?.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(SNIPPETS[activeTab]);
    copyBtn.textContent = "Copied!";
    setTimeout(() => {
      copyBtn.textContent = "Copy";
    }, 1500);
  } catch {
    copyBtn.textContent = "Copy failed";
  }
});

// Diagram lightbox
const lightbox = document.getElementById("lightbox");
const archImage = document.getElementById("archImage");
const openZoom = document.getElementById("openZoom");
const closeZoom = document.getElementById("closeZoom");

const showLightbox = () => {
  if (!lightbox) return;
  lightbox.classList.add("open");
  lightbox.setAttribute("aria-hidden", "false");
};

const hideLightbox = () => {
  if (!lightbox) return;
  lightbox.classList.remove("open");
  lightbox.setAttribute("aria-hidden", "true");
};

archImage?.addEventListener("click", showLightbox);
openZoom?.addEventListener("click", showLightbox);
closeZoom?.addEventListener("click", hideLightbox);
lightbox?.addEventListener("click", (event) => {
  if (event.target === lightbox) hideLightbox();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") hideLightbox();
});
