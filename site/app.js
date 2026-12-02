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

if (copyBtn) {
  copyBtn.addEventListener("click", async () => {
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
}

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
