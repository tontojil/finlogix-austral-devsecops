"use strict";

let jwtToken = null;
let sessionSeq = 0;
let authInFlight = false;

function clearElement(el) {
  while (el.firstChild) {
    el.removeChild(el.firstChild);
  }
}

function setAuthControlsDisabled(disabled) {
  authInFlight = disabled;
  document.getElementById("btnLiq").disabled = disabled;
  document.getElementById("btnLogout").disabled = disabled;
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
  const wrap = document.getElementById("liqTableWrap");
  const meta = document.getElementById("liqMeta");
  const username = document.getElementById("user").value.trim();
  const password = document.getElementById("pass").value;

  // Invalida token anterior inmediatamente y bloquea consultas mientras cambia la sesión
  sessionSeq += 1;
  const currentSeq = sessionSeq;
  jwtToken = null;
  setAuthControlsDisabled(true);
  clearElement(wrap);
  out.textContent = "Autenticando nueva sesión...";
  meta.textContent = "Cambio de cuenta en curso; resultados previos descartados.";

  try {
    const res = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json();
    if (currentSeq !== sessionSeq) {
      return;
    }
    if (!res.ok) {
      jwtToken = null;
      out.textContent = `HTTP ${res.status}: ${data.detail || "No autorizado"}`;
      meta.textContent = "Autenticación rechazada. Sin sesión activa.";
      return;
    }
    jwtToken = data.access_token;
    out.textContent = `Autenticado OK | Rol: ${data.role} | Tenant: ${data.tenant_id} | TTL ${data.expires_in_seconds}s | AZ: ${data.served_by.availability_zone}`;
    meta.textContent = "Sesión actualizada. Presione 'Consultar liquidaciones' para cargar registros del usuario actual.";
  } catch (err) {
    if (currentSeq === sessionSeq) {
      jwtToken = null;
      out.textContent = String(err);
    }
  } finally {
    if (currentSeq === sessionSeq) {
      setAuthControlsDisabled(false);
    }
  }
}

async function logout() {
  const out = document.getElementById("authOut");
  const wrap = document.getElementById("liqTableWrap");
  const meta = document.getElementById("liqMeta");
  sessionSeq += 1;
  const currentSeq = sessionSeq;
  clearElement(wrap);
  meta.textContent = "Requiere JWT válido con revocación distribuida y aislamiento por rol y tenant (NIST IA-2 / IA-8 / AC-3 / AC-12).";

  const tokenToRevoke = jwtToken;
  jwtToken = null;

  if (!tokenToRevoke) {
    out.textContent = "No existía sesión activa en el navegador.";
    return;
  }

  try {
    const res = await fetch("/api/v1/auth/logout", {
      method: "POST",
      headers: { Authorization: `Bearer ${tokenToRevoke}` },
    });
    const data = await res.json().catch(() => ({}));
    if (currentSeq !== sessionSeq) {
      return;
    }
    if (res.ok) {
      out.textContent = `Sesión cerrada y token revocado en almacén compartido (jti: ${data.revoked_jti || "ok"}).`;
    } else {
      out.textContent = `Sesión eliminada localmente, pero el servidor respondió HTTP ${res.status}: ${data.detail || "error al revocar"}.`;
    }
  } catch (err) {
    if (currentSeq === sessionSeq) {
      out.textContent = `Sesión eliminada localmente; error de red al notificar revocación al servidor: ${String(err)}`;
    }
  }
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
  if (authInFlight) {
    return;
  }
  const meta = document.getElementById("liqMeta");
  const wrap = document.getElementById("liqTableWrap");
  const reqSeq = sessionSeq;
  const headers = jwtToken ? { Authorization: `Bearer ${jwtToken}` } : {};
  try {
    const res = await fetch("/api/v1/liquidaciones", { headers });
    const data = await res.json();
    if (reqSeq !== sessionSeq) {
      return;
    }
    if (!res.ok) {
      meta.textContent = `Acceso denegado (HTTP ${res.status}): ${data.detail || "No autorizado"}`;
      clearElement(wrap);
      return;
    }
    meta.textContent = `Usuario: ${data.authenticated_user} | Rol: ${data.role} | Tenant: ${data.tenant_id} | Registros visibles: ${data.total} | Nodo: ${data.served_by.availability_zone} (${data.served_by.instance_id})`;
    renderTable(wrap, data.liquidaciones);
  } catch (err) {
    if (reqSeq === sessionSeq) {
      meta.textContent = String(err);
    }
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("btnHealth").addEventListener("click", checkHealth);
  document.getElementById("btnLogin").addEventListener("click", login);
  document.getElementById("btnLogout").addEventListener("click", logout);
  document.getElementById("btnLiq").addEventListener("click", loadLiquidaciones);
  checkHealth();
});
