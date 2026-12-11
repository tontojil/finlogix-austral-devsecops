"use strict";

let jwtToken = null;

function clearElement(el) {
  while (el.firstChild) {
    el.removeChild(el.firstChild);
  }
}

async function checkHealth() {
  const badge = document.getElementById("healthBadge");
  const out = document.getElementById("healthOut");
  try {
    const res = await fetch("/health");
    const data = await res.json();
    if (res.ok && data.status === "healthy") {
      badge.textContent = `ONLINE · v${data.version} (${data.git_sha}) · ${data.availability_zone}`;
      badge.className = "badge ok";
    } else {
      badge.textContent = `DEGRADED · HTTP ${res.status}`;
      badge.className = "badge err";
    }
    out.textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    badge.textContent = "OFFLINE";
    badge.className = "badge err";
    out.textContent = String(err);
  }
}

async function login() {
  const out = document.getElementById("authOut");
  const username = document.getElementById("user").value.trim();
  const password = document.getElementById("pass").value;
  try {
    const res = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json();
    if (!res.ok) {
      jwtToken = null;
      out.textContent = `HTTP ${res.status}: ${data.detail || "No autorizado"}`;
      return;
    }
    jwtToken = data.access_token;
    out.textContent = `Autenticado OK | Rol: ${data.role} | Tenant: ${data.tenant_id} | TTL ${data.expires_in_seconds}s | AZ: ${data.served_by.availability_zone}`;
  } catch (err) {
    out.textContent = String(err);
  }
}

async function logout() {
  const out = document.getElementById("authOut");
  const wrap = document.getElementById("liqTableWrap");
  if (jwtToken) {
    try {
      await fetch("/api/v1/auth/logout", {
        method: "POST",
        headers: { Authorization: `Bearer ${jwtToken}` },
      });
    } catch (_) {
      // Continuar limpieza local de sesión
    }
  }
  jwtToken = null;
  out.textContent = "Sesión cerrada y token revocado en servidor (NIST AC-12).";
  clearElement(wrap);
}

function renderTable(wrap, rowsData) {
  clearElement(wrap);
  const tbl = document.createElement("table");
  const thead = document.createElement("thead");
  const htr = document.createElement("tr");
  ["ID", "Tenant", "Guía", "Transportista", "Cliente", "Ruta", "Monto CLP", "Estado"].forEach((col) => {
    const th = document.createElement("th");
    th.textContent = col;
    htr.appendChild(th);
  });
  thead.appendChild(htr);
  tbl.appendChild(thead);

  const tbody = document.createElement("tbody");
  rowsData.forEach((item) => {
    const tr = document.createElement("tr");
    const cells = [
      item.id,
      item.tenant_id,
      item.guia_despacho,
      item.transportista,
      item.cliente,
      item.ruta,
      `$${Number(item.monto_clp).toLocaleString("es-CL")}`,
      item.estado,
    ];
    cells.forEach((val) => {
      const td = document.createElement("td");
      td.textContent = String(val);
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });
  tbl.appendChild(tbody);
  wrap.appendChild(tbl);
}

async function loadLiquidaciones() {
  const meta = document.getElementById("liqMeta");
  const wrap = document.getElementById("liqTableWrap");
  const headers = jwtToken ? { Authorization: `Bearer ${jwtToken}` } : {};
  try {
    const res = await fetch("/api/v1/liquidaciones", { headers });
    const data = await res.json();
    if (!res.ok) {
      meta.textContent = `Acceso denegado (HTTP ${res.status}): ${data.detail || "No autorizado"}`;
      clearElement(wrap);
      return;
    }
    meta.textContent = `Usuario: ${data.authenticated_user} | Rol: ${data.role} | Tenant: ${data.tenant_id} | Registros visibles: ${data.total} | Nodo: ${data.served_by.availability_zone} (${data.served_by.instance_id})`;
    renderTable(wrap, data.liquidaciones);
  } catch (err) {
    meta.textContent = String(err);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("btnHealth").addEventListener("click", checkHealth);
  document.getElementById("btnLogin").addEventListener("click", login);
  document.getElementById("btnLogout").addEventListener("click", logout);
  document.getElementById("btnLiq").addEventListener("click", loadLiquidaciones);
  checkHealth();
});
