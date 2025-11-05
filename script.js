document.addEventListener("DOMContentLoaded", () => {
  // --- Referencias de Elementos ---
  const trafficLog = document.getElementById("traffic-log");
  const ipInput = document.getElementById("ip-input");
  const packetButtons = document.querySelectorAll(".packet-btn");
  const registeredIpsCountElement = document.getElementById(
    "registered-ips-count"
  ); // Autómata Display Elements

  const currentIpElement = document.getElementById("current-ip");
  const currentStateElement = document.getElementById("current-state");
  const currentDescriptionElement = document.getElementById(
    "current-description"
  );
  const allNodes = document.querySelectorAll(".node-circle");
  const allEdges = document.querySelectorAll(".edge-line"); // --- Configuración y Estado --- // LISTA BLANCA DE IPS PERMITIDAS

  const ALLOWED_IPS = ["192.168.1.10", "192.168.1.12", "192.168.1.20"];
  const MAX_REGISTERED_IPS = ALLOWED_IPS.length; // Máximo 3 IPs

  let registeredIPs = []; // Almacenará las IPs permitidas una vez que envíen tráfico.
  let currentMonitoredIP = null; // La IP cuya actividad se muestra en el autómata // Estructura del Autómata (mejorada con descripciones)

  const tcpAutomata = {
    q0: { SYN: { nextState: "q1", description: "SYN_SENT" } }, // Inicial -> SYN_RECEIVED
    q1: {
      ACK: { nextState: "q2", description: "ESTABLISHED" },
      FIN: { nextState: "q4", description: "CLOSE_WAIT_CLIENT" },
    }, // SYN_RECEIVED -> ESTABLISHED o FIN_WAIT
    q2: {
      DATA: { nextState: "q3", description: "DATA_TRANSFER" },
      FIN: { nextState: "q4", description: "CLOSE_WAIT_SERVER" },
    }, // ESTABLISHED -> DATA o FIN_WAIT
    q3: {
      DATA: { nextState: "q3", description: "DATA_TRANSFER" },
      FIN: { nextState: "q4", description: "FIN_WAIT_2" },
    }, // DATA -> DATA o FIN
    q4: { ACK: { nextState: "q0", description: "CLOSED" } }, // CLOSE_WAIT -> CLOSED
  }; // Estado de las conexiones

  let activeConnections = {}; // --- Funciones de Utilidad ---

  function isValidIP(ip) {
    // Regex simple para validar formato IPv4 (ej: 192.168.1.1)
    return /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(ip);
  }
  /**
   * Resalta el nodo y la transición activa en el SVG.
   * @param {string} fromState El estado de origen.
   * @param {string} toState El estado de destino.
   * @param {string} packet El paquete TCP.
   */

  function highlightAutomata(fromState, toState, packet) {
    // Limpiar resaltado previo
    allNodes.forEach((node) => node.classList.remove("active"));
    allEdges.forEach((edge) => {
      edge.classList.remove("active");
      edge.setAttribute("marker-end", "url(#arrowhead)");
    });
    document.querySelectorAll(".loop-path").forEach((loop) => {
      loop.style.stroke = "gray";
      loop.style.strokeWidth = "2";
    }); // Resaltar el nodo actual (destino)

    const activeNode = document.getElementById(`${toState}-node`);
    if (activeNode) {
      activeNode.classList.add("active");
    } // Resaltar la transición (línea)

    const activeEdge = Array.from(allEdges).find(
      (edge) =>
        edge.dataset.from === fromState &&
        edge.dataset.to === toState &&
        edge.dataset.packet === packet
    );

    if (activeEdge) {
      activeEdge.classList.add("active");
      activeEdge.setAttribute("marker-end", "url(#arrowhead-active)");
    } // Caso especial para el loop q3 -> q3

    const loopEdge = document.querySelector(
      `.loop-path[data-from="${fromState}"][data-to="${toState}"][data-packet="${packet}"]`
    );
    if (loopEdge) {
      loopEdge.style.stroke = "var(--color-highlight)";
      loopEdge.style.strokeWidth = "3";
    }
  }
  /**
   * Procesa un paquete TCP para una IP dada.
   * @param {string} ip La IP origen.
   * @param {string} packet El paquete TCP (SYN, ACK, DATA, FIN).
   */

  function processPacket(ip, packet) {
    // CAMBIO 1: Modificar la validación de formato de IP para no mostrar alert
    if (!isValidIP(ip)) {
      // Ya no usamos alert, simplemente retornamos para no procesar el paquete inválido
      console.error("Formato de IP inválido ingresado:", ip);
      return;
    }

    let isNewIP = !activeConnections.hasOwnProperty(ip);
    let action = "ACEPTADO";
    let isBlocked = false;
    let fromState = "q0";
    let toState = "q0";
    let description = "IP no permitida"; // 1. Verificar la Lista Blanca (Permitir solo .10, .12, .20)

    if (!ALLOWED_IPS.includes(ip)) {
      action = "DENEGADO";
      isBlocked = true;
      toState = "q0";
      description = "DENEGADO: IP no autorizada"; // No creamos una conexión en activeConnections
    } else {
      // IP permitida, procesar la conexión
      if (isNewIP) {
        registeredIPs.push(ip);
        activeConnections[ip] = {
          state: "q0",
          attempts: 0,
          description: "Esperando SYN",
        };
        registeredIpsCountElement.textContent = registeredIPs.length;
        currentMonitoredIP = ip; // Monitoreamos la nueva IP automáticamente
      }

      let connection = activeConnections[ip];
      fromState = connection.state;
      toState = connection.state;
      description = connection.description; // 2. Simular la transición de estado (Firewall AFD)

      const transition =
        tcpAutomata[connection.state] && tcpAutomata[connection.state][packet];

      if (transition) {
        // Transición Válida según el Autómata
        connection.state = transition.nextState;
        connection.description = transition.description;
        connection.attempts = 0;
        toState = connection.state;
        description = connection.description;
      } else {
        // Transición No Válida (Ataque/Paquete inesperado)
        if (connection.attempts < 3) {
          // Simular un intento fallido (Ataque DoS simple)
          connection.attempts++;
          action = "FALLO";
          description = `Intento ${connection.attempts} de ataque en estado '${fromState}'`;

          if (connection.attempts >= 3) {
            // Bloqueo definitivo
            action = "BLOQUEADO";
            isBlocked = true;
            description = "BLOQUEADO por superar límite de fallos";
          }
        } else {
          // Ya estaba bloqueado
          action = "BLOQUEADO";
          isBlocked = true;
        }
        toState = fromState; // El estado no cambia si la transición es inválida
      }
    } // Fin del bloque 'IP permitida' // 3. Crear y mostrar la nueva fila en el panel de monitoreo

    const logRow = document.createElement("div"); // Clase 'accepted' solo si es 'ACEPTADO', 'blocked' si es 'BLOQUEADO' o 'DENEGADO'
    const rowClass = isBlocked
      ? "blocked"
      : action === "ACEPTADO"
      ? "accepted"
      : ""; // Usamos q0 si fue una IP no permitida (DENIED), o el estado actual de la conexión.

    const stateToShow = isBlocked && !ALLOWED_IPS.includes(ip) ? "q0" : toState;

    logRow.className = `log-row ${rowClass}`;
    logRow.innerHTML = `
            <span class="col-ip">${ip}</span>
            <span class="col-estado-tcp">${packet}</span>
            <span class="col-estado-ip">${stateToShow}</span>
            <span class="col-intentos">${
      ALLOWED_IPS.includes(ip) ? activeConnections[ip].attempts : 0
    }</span>
            <span class="col-accion">**${action}**</span>
        `; // Añadir al inicio del log

    if (trafficLog.children.length > 15) {
      trafficLog.removeChild(trafficLog.lastChild);
    }
    trafficLog.prepend(logRow); // 4. Actualizar el estado del autómata si es la IP monitoreada

    if (ip === currentMonitoredIP) {
      currentIpElement.textContent = ip;
      currentStateElement.textContent = stateToShow;
      currentDescriptionElement.textContent = description; // Solo resaltamos la transición si la IP fue aceptada y la acción fue ACEPTADO

      if (!isBlocked && action === "ACEPTADO") {
        highlightAutomata(fromState, toState, packet);
      } else {
        // Si fue bloqueo/fallo (incluyendo DENEGADO), solo resaltamos el nodo actual (q0 si fue denegada, o el estado de fallo si es registrada)
        highlightAutomata(stateToShow, stateToShow, "");
      }
    }
  } // --- Inicialización y Event Listeners --- // Inicializar el autómata al estado q0

  highlightAutomata("q0", "q0", "");
  currentIpElement.textContent = "Ninguna IP";
  currentStateElement.textContent = "q0";
  currentDescriptionElement.textContent = "Esperando conexión SYN (q0)";
  registeredIpsCountElement.textContent = registeredIPs.length; // Muestra 0/3 al inicio // 1. Evento para botones de paquete

  packetButtons.forEach((button) => {
    button.addEventListener("click", () => {
      const ip = ipInput.value.trim();
      const packet = button.dataset.packet;
      processPacket(ip, packet);
    });
  }); // 2. Evento para cambiar la IP monitoreada (solo si está registrada)

  ipInput.addEventListener("change", () => {
    const ip = ipInput.value.trim();
    if (registeredIPs.includes(ip)) {
      currentMonitoredIP = ip;
      const connection = activeConnections[ip]; // Actualizar la vista del autómata al estado de la IP seleccionada

      currentIpElement.textContent = ip;
      currentStateElement.textContent = connection.state;
      currentDescriptionElement.textContent = connection.description;
      highlightAutomata(connection.state, connection.state, ""); // Solo resaltamos el nodo actual
    } else {
      // Si la IP no está en la lista blanca y se intenta seleccionar, volvemos a mostrar el estado por defecto (q0) y el mensaje de IP no autorizada.
      currentIpElement.textContent = ip;
      currentStateElement.textContent = "q0";
      currentDescriptionElement.textContent =
        "IP no autorizada o no registrada. Estado: q0 (Esperando SYN)";
      highlightAutomata("q0", "q0", ""); // CAMBIO 2: Eliminar la ventana de alerta (alert)
    }
  });
});
