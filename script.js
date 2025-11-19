document.addEventListener("DOMContentLoaded", () => {
  // --- Referencias de Elementos ---
  const trafficLog = document.getElementById("traffic-log");
  const ipInput = document.getElementById("ip-input");
  const registeredIpsCountElement = document.getElementById(
    "registered-ips-count"
  );
  const fullSequenceButton = document.getElementById("full-sequence-btn");

  // --- NUEVA REFERENCIA: Botón de fallo específico ---
  const failureSequenceButton = document.createElement("button");
  failureSequenceButton.id = "failure-sequence-btn";
  failureSequenceButton.className = "primary-btn";
  failureSequenceButton.textContent =
    "Simular Fallo: SYN -> ACK -> 3x Fallo -> q5";

  // Añadir el nuevo botón de fallo al DOM
  const packetButtonsContainer = document.querySelector(".packet-buttons");
  if (packetButtonsContainer) {
    packetButtonsContainer.appendChild(failureSequenceButton);
  }

  const currentIpElement = document.getElementById("current-ip");
  const currentStateElement = document.getElementById("current-state");
  const currentDescriptionElement = document.getElementById(
    "current-description"
  );
  const allNodes = document.querySelectorAll(".node-circle");
  const allEdges = document.querySelectorAll(".edge-line");
  const allLoopPaths = document.querySelectorAll(".loop-path"); // --- Configuración y Estado --- // LISTA BLANCA DE IPS PERMITIDAS (Añadida 192.168.1.24 para la prueba)

  const ALLOWED_IPS = [
    "192.168.1.10",
    "192.168.1.12",
    "192.168.1.20",
    "192.168.1.24",
  ];
  const MAX_REGISTERED_IPS = ALLOWED_IPS.length;

  let registeredIPs = [];
  let currentMonitoredIP = null;

  const tcpAutomata = {
    q0: {
      SYN: { nextState: "q1", description: "SYN_SENT" },
      ACK: { nextState: "q5", description: "RECHAZADO: ACK inesperado" },
      DATA: { nextState: "q5", description: "RECHAZADO: DATA inesperado" },
      FIN: { nextState: "q5", description: "RECHAZADO: FIN inesperado" },
    },
    q1: {
      ACK: { nextState: "q2", description: "ESTABLISHED" },
      FIN: { nextState: "q4", description: "CLOSE_WAIT_CLIENT" },
      SYN: { nextState: "q5", description: "RECHAZADO: SYN Duplicado" },
      DATA: { nextState: "q5", description: "RECHAZADO: DATA en SYN_SENT" },
    },
    q2: {
      DATA: { nextState: "q3", description: "DATA_TRANSFER" },
      FIN: { nextState: "q4", description: "CLOSE_WAIT_SERVER" },
      SYN: { nextState: "q5", description: "RECHAZADO: SYN inesperado" },
      ACK: { nextState: "q5", description: "RECHAZADO: ACK Duplicado" },
    },
    q3: {
      DATA: { nextState: "q3", description: "DATA_TRANSFER" },
      FIN: { nextState: "q4", description: "FIN_WAIT_2" },
      SYN: { nextState: "q5", description: "RECHAZADO: SYN inesperado" },
      ACK: { nextState: "q5", description: "RECHAZADO: ACK inesperado" },
    },
    q4: {
      ACK: { nextState: "q0", description: "CLOSED" },
      SYN: { nextState: "q5", description: "RECHAZADO: SYN inesperado" },
      DATA: { nextState: "q5", description: "RECHAZADO: DATA inesperado" },
      FIN: { nextState: "q5", description: "RECHAZADO: FIN Duplicado" },
  	},
    q5: {
      // El estado q5 es el estado final de rechazo/trampa.
      SYN: { nextState: "q5", description: "BLOQUEADO (Permanente)" },
      ACK: { nextState: "q5", description: "BLOQUEADO (Permanente)" },
      DATA: { nextState: "q5", description: "BLOQUEADO (Permanente)" },
      FIN: { nextState: "q5", description: "BLOQUEADO (Permanente)" },
    },
  };

  let activeConnections = {};

  function isValidIP(ip) {
    return /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(ip);
  }

  function highlightAutomata(fromState, toState, packet) {
    // Limpiar resaltado previo (sin cambios)
    allNodes.forEach((node) => node.classList.remove("active"));
    allEdges.forEach((edge) => {
      edge.classList.remove("active");
      edge.setAttribute("marker-end", "url(#arrowhead)");
      if (edge.dataset.to === "q5") {
        // Asegura que las flechas de rechazo siempre usen el color de bloqueo
        edge.setAttribute("marker-end", "url(#arrowhead-blocked)");
      }
    });
    allLoopPaths.forEach((loop) => {
      loop.style.stroke = "gray";
      loop.style.strokeWidth = "2";
    }); // Resaltar el nodo actual (destino) solo si no se ha cerrado completamente (q0)

    if (toState !== "q0" || fromState === "q0") {
      const activeNode = document.getElementById(`${toState}-node`);
      if (activeNode) {
        activeNode.classList.add("active");
      }
    } // Resaltar la transición (línea)

    const activeEdge = Array.from(allEdges).find(
      (edge) =>
        edge.dataset.from === fromState &&
        (edge.dataset.to === toState ||
          (toState === "q5" && edge.dataset.to === "q5")) &&
        (edge.dataset.packet === packet || edge.dataset.packet === "OTHER")
    ); // CASO ESPECIAL: Si la transición es a q5 y no es un paquete TCP válido, usamos la flecha OTHER

    if (toState === "q5" && activeEdge) {
      activeEdge.classList.add("active");
      activeEdge.setAttribute("marker-end", "url(#arrowhead-blocked)");
    } else if (activeEdge) {
      activeEdge.classList.add("active");
      activeEdge.setAttribute("marker-end", "url(#arrowhead-active)");
    } // Caso especial para el loop (sin cambios significativos)

    const loopEdge = Array.from(allLoopPaths).find(
      (loop) =>
        loop.dataset.from === fromState &&
        loop.dataset.to === toState &&
        (loop.dataset.packet === packet || loop.dataset.packet === "ALL")
    );
    if (loopEdge) {
      if (fromState === "q5") {
        loopEdge.style.stroke = "var(--color-blocked)";
        loopEdge.style.strokeWidth = "3";
      } else {
        loopEdge.style.stroke = "var(--color-highlight)";
        loopEdge.style.strokeWidth = "3";
      }
    } // Limpiar/Establecer el estilo del nodo q5

    const q5Node = document.getElementById("q5-node");
    if (q5Node) {
      if (toState === "q5") {
        q5Node.classList.add("blocked-node"); // Nuevo estilo de nodo bloqueado
      } else {
        q5Node.classList.remove("blocked-node");
      }
    }
  }

  function processPacket(ip, packet, isFullSequence = false) {
    if (!isValidIP(ip)) {
      console.error("Formato de IP inválido ingresado:", ip);
      return;
    }

    let isNewIP = !activeConnections.hasOwnProperty(ip);
    let action = "ACEPTADO";
    let isPermanentlyBlocked = false;
    let fromState = "q0";
    let toState = "q0";
    let description = "Esperando SYN";

    // 1. Verificar la Lista Blanca
    if (!ALLOWED_IPS.includes(ip)) {
      // Si la IP no está permitida, se va directamente a q5 y se bloquea.
      action = "BLOQUEADO";
      isPermanentlyBlocked = true;
      fromState = isNewIP ? "q0" : activeConnections[ip]?.state || "q0";
      toState = "q5";
      description = "BLOQUEADO: IP no autorizada";

      activeConnections[ip] = {
        state: "q5",
        attempts: 3,
        description: description,
      };

      // Si es una secuencia completa, loguea el bloqueo y detiene la ejecución.
      if (isFullSequence) {
        const logPacket = isNewIP ? "INITIAL_CHECK" : packet; // Usa INITIAL_CHECK para el log de bloqueo inicial
        logTraffic(ip, logPacket, action, activeConnections[ip]);
        if (ip === currentMonitoredIP) {
          updateAutomataMonitor(
            ip,
            activeConnections[ip],
            fromState,
            toState,
            "OTHER",
            action
          );
        }
        return activeConnections[ip];
      }
    } else {
      // --- LÓGICA PARA IP PERMITIDA (Permitir el procesamiento del paquete) ---

      // Si la IP es permitida y ES el paquete INITIAL_CHECK (es decir, una IP nueva/inicializando
      // en runFullSequence), simplemente se inicializa la conexión y SE EVITA el log.
      if (packet === "INITIAL_CHECK" && isNewIP) {
        registeredIPs.push(ip);
        activeConnections[ip] = {
          state: "q0",
          attempts: 0,
          description: "Esperando SYN",
        };
        registeredIpsCountElement.textContent = registeredIPs.length;
        currentMonitoredIP = ip;

        // Se retorna el estado inicial sin loguear un evento.
        return activeConnections[ip];
      }

      // Si llega aquí con una IP permitida y NO es INITIAL_CHECK, o ya está registrada.

      let connection = activeConnections[ip];
      fromState = connection.state;
      toState = connection.state;
      description = connection.description;
      let finalStateBeforeLog = ""; // Usado para el log si la conexión se cierra.

      // 2. Simular la transición de estado (Firewall AFD)
      const transition =
        tcpAutomata[connection.state] && tcpAutomata[connection.state][packet];

      if (transition && transition.nextState !== "q5") {
        // Transición Válida/Normal
        connection.state = transition.nextState;
        connection.description = transition.description;
        connection.attempts = 0;
        toState = connection.state;
        description = connection.description;

        // AÑADIDO: Lógica para la limpieza de la conexión
        if (toState === "q0" && packet === "ACK") {
          // ⭐️ LÓGICA DE LIMPIEZA AL COMPLETAR LA SECUENCIA FIN -> ACK -> q0
          finalStateBeforeLog = "CLOSED";

          delete activeConnections[ip];
          const index = registeredIPs.indexOf(ip);
          if (index > -1) {
            registeredIPs.splice(index, 1);
          }
          registeredIpsCountElement.textContent = registeredIPs.length;

          return {
            state: finalStateBeforeLog,
            attempts: 0,
            description: "Conexión Cerrada Exitosamente",
            fromState: fromState,
            toState: toState, // q0
            packet: packet,
            action: action,
          };
        }
      } else if (transition && transition.nextState === "q5") {
        // Transición Válida (Lleva al estado de Rechazo q5)
        connection.state = "q5";
        connection.description = transition.description;
        connection.attempts = 3;
        action = "RECHAZADO";
        isPermanentlyBlocked = true;
        toState = "q5";
        description = connection.description;
      } else if (connection.state === "q5") {
        // Si ya está en q5, permanece en q5
        action = "RECHAZADO";
        isPermanentlyBlocked = true;
        toState = "q5";
        description = "BLOQUEADO (Permanente)";
      } else {
        // Transición No Válida (Paquete inesperado)
        connection.attempts++;
        action = "FALLO";
        description = `Intento ${connection.attempts} de ataque en estado '${fromState}'`;
        toState = fromState; // El estado no cambia

        if (connection.attempts >= 3) {
          // Bloqueo definitivo (¡Transición a q5 por límite de fallos!)
          connection.state = "q5";
  	      action = "BLOQUEADO";
          isPermanentlyBlocked = true;
          description = "BLOQUEADO: Superó límite de fallos";
          toState = "q5";
        }
      }
    } // Fin del bloque 'IP permitida'

    // 3. Crear y mostrar la nueva fila en el panel de monitoreo (Solo si no fue INITIAL_CHECK de una IP permitida)
    if (packet !== "INITIAL_CHECK" || !ALLOWED_IPS.includes(ip)) {
      const connectionInfo = activeConnections[ip] || {
        state: toState, // Usa toState para el estado final en caso de bloqueo inmediato.
        attempts: 3,
        description: description,
      };
      logTraffic(ip, packet, action, connectionInfo); // 4. Actualizar el estado del autómata si es la IP monitoreada

      if (ip === currentMonitoredIP) {
        updateAutomataMonitor(
          ip,
          connectionInfo,
          fromState,
          toState,
          packet,
          action
        );
      }
    }

    return activeConnections[ip] || connectionInfo; // Retornar el estado para la secuencia completa (incluye el caso q5 inmediato)
  }

  function logTraffic(ip, packet, action, connectionInfo) {
    const logRow = document.createElement("div");
    let displayState = connectionInfo.state;
    let displayAction = action; // Si la conexión se cerró (manejado por el retorno especial en processPacket), // se asegura el estado final para el log.

    if (connectionInfo.state === "CLOSED") {
      displayState = "q0 (CLOSED)";
      displayAction = "CERRADA";
    }

    const rowClass =
      action === "BLOQUEADO" || action === "RECHAZADO" || action === "FALLO"
        ? "blocked"
        : action === "ACEPTADO"
        ? "accepted"
        : "";

    logRow.className = `log-row ${rowClass}`;
    logRow.innerHTML = `
        <span class="col-ip">${ip}</span>
        <span class="col-estado-tcp">${packet}</span>
        <span class="col-estado-ip">${displayState}</span>
        <span class="col-intentos">${connectionInfo.attempts}</span>
        <span class="col-accion">**${displayAction}**</span>
      `;

    if (trafficLog.children.length > 15) {
      trafficLog.removeChild(trafficLog.lastChild);
    }
    trafficLog.prepend(logRow);
    trafficLog.scrollTop = 0; // Asegura que se vea el último log
  }

  function updateAutomataMonitor(
    ip,
    connectionInfo,
    fromState,
    toState,
    packet,
    action
  ) {
    let displayState = connectionInfo.state;
    let displayDescription = connectionInfo.description;
    let actualToState = toState;
    let actualFromState = fromState;

    if (connectionInfo.state === "CLOSED") {
      // Si la conexión se cerró, ajustamos lo que se muestra en el monitor.
      displayState = "q0";
      displayDescription = "Conexión Cerrada Exitosamente. IP liberada."; // Forzamos el autómata a mostrar la transición final (q4 -> q0)
      actualToState = "q0";
      actualFromState = "q4";
      highlightAutomata(actualFromState, actualToState, packet); // Además, movemos el monitoreo al estado inicial de 'ninguna IP'
      currentMonitoredIP = null;
      ip = "NINGUNA IP";
    } else {
      if (
        action === "ACEPTADO" ||
        action === "RECHAZADO" ||
        action === "BLOQUEADO"
      ) {
        // Resaltar la transición normal, de rechazo por autómata, o de bloqueo por lista blanca/fallos
        const transitionPacket =
          fromState === "q0" && toState === "q5" && !ALLOWED_IPS.includes(ip)
            ? "OTHER" // Bloqueo por lista blanca (se usa la etiqueta 'OTHER' en el SVG)
            : fromState !== toState || fromState === "q3" || fromState === "q5"
            ? packet // Transición real (incluye loops en q3 y q5)
            : ""; // Si es fallo (fromState === toState) y no es loop, no hay transición de línea.
        highlightAutomata(fromState, toState, transitionPacket);
      } else {
        // Si fue fallo, solo se resalta el nodo actual
        highlightAutomata(fromState, fromState, "");
      }
    }

    currentIpElement.textContent = ip;
    currentStateElement.textContent = displayState;
    currentStateElement.className = `active-state ${
      displayState === "q5" ? "blocked-state" : "active-state"
    }`;
    currentDescriptionElement.textContent = displayDescription;
  } // --- NUEVA LÓGICA DE BOTÓN ÚNICO ---

  async function runFullSequence() {
    const ip = ipInput.value.trim();
    if (!isValidIP(ip)) {
      alert("Por favor, introduce una dirección IP válida.");
      return;
    } // Deshabilitar botón durante la ejecución

    fullSequenceButton.disabled = true;
    fullSequenceButton.textContent = "Simulando...";
    failureSequenceButton.disabled = true; // Deshabilitar el otro botón // Asegurarse de que esta sea la IP monitoreada antes de la secuencia.

    currentMonitoredIP = ip; // Forzar el monitoreo al estado inicial si la IP no estaba activa

    if (!activeConnections.hasOwnProperty(ip)) {
      updateAutomataMonitor(
        ip,
        { state: "q0", attempts: 0, description: "Esperando SYN" },
        "q0",
        "q0",
        "",
        "INIT"
      );
      await new Promise((resolve) => setTimeout(resolve, 500));
    } // 1. Verificar la IP y, si es nueva y permitida, inicializar sin log.
    let currentState = activeConnections[ip];
    let isNewIP = !currentState;

    // ⭐️ CORRECCIÓN APLICADA AQUÍ ⭐️
    if (!ALLOWED_IPS.includes(ip)) {
      // Caso 1: IP NO permitida -> Bloqueo inmediato
      currentState = processPacket(ip, "INITIAL_CHECK", true);
    } else if (isNewIP) {
      // Caso 2: IP permitida y nueva -> Inicializar sin loguear INITIAL_CHECK
      currentState = processPacket(ip, "INITIAL_CHECK", true); // Esto ahora inicializa y retorna q0 sin log.
      // Si no está en activeConnections, el processPacket la habrá añadido y devuelto su estado q0.
    }

    // Si la IP no está permitida, currentState.state será 'q5' y la ejecución se detiene.
    if (
      currentState &&
      currentState.state === "q5" &&
      !ALLOWED_IPS.includes(ip)
    ) {
      // Si la IP fue bloqueada por no estar en la lista blanca, el processPacket ya lo manejó en el log y el monitor
      fullSequenceButton.disabled = false;
      failureSequenceButton.disabled = false;
      fullSequenceButton.textContent =
        "Simular Secuencia Completa TCP (SYN -> ACK -> DATA -> FIN -> ACK)";
      return;
    } // Si es válida (está en q0 o en cualquier estado de conexión activa), ejecuta la secuencia.

    const sequence = ["SYN", "ACK", "DATA", "FIN", "ACK"]; // Reinicia la conexión si la secuencia es exitosa o si se bloquea por fallo

    let sequenceFinished = false; // Usar un bucle para procesar cada paquete

    for (const packet of sequence) {
      // Pequeña pausa para que se vea la animación si es la IP monitoreada
      await new Promise((resolve) => setTimeout(resolve, 500)); // Procesa el paquete actual

      const result = processPacket(ip, packet, true);
      currentState = result; // ⭐️ Si processPacket retorna un objeto con estado 'CLOSED', fue la transición final (q4->q0).

      if (currentState.state === "CLOSED") {
        console.log(
          `Secuencia completa finalizada: Conexión Cerrada (ACK de FIN)`
        ); // Actualizamos el monitor por última vez (caso especial para CLOSED)
        updateAutomataMonitor(
          ip,
          currentState,
          currentState.fromState,
          currentState.toState,
          currentState.packet,
          currentState.action
        );
        sequenceFinished = true;
        break; // Detener la secuencia
      } // Si el estado es q5 (bloqueado por secuencia incorrecta o límite de fallos), se detiene la ejecución

      if (currentState.state === "q5") {
        console.log(
          `Secuencia completa detenida: Bloqueado en estado: ${packet}`
        );
        sequenceFinished = true;
        break;
      }
    } // Pequeña pausa final para visualizar el último estado

    await new Promise((resolve) => setTimeout(resolve, 500)); // Volver a habilitar el botón

    fullSequenceButton.disabled = false;
    failureSequenceButton.disabled = false;
    fullSequenceButton.textContent =
      "Simular Secuencia Completa TCP (SYN -> ACK -> DATA -> FIN -> ACK)"; // Si la secuencia terminó y la conexión fue cerrada, movemos el foco al estado inicial si no hay más conexiones activas

    if (sequenceFinished && currentState.state === "CLOSED") {
      currentMonitoredIP = null; // Detener el monitoreo de esta IP
      ipInput.value = ""; // Limpiar el input para un nuevo monitoreo
      highlightAutomata("q0", "q0", ""); // Volver al estado inicial de visualización
      currentIpElement.textContent = "NINGUNA IP";
      currentStateElement.textContent = "q0";
      currentStateElement.className = "active-state";
      currentDescriptionElement.textContent = "Esperando conexión SYN (q0)";
    }
  }

  // --- NUEVA FUNCIÓN PARA LA SIMULACIÓN DE FALLO ESPECÍFICO ---

  async function runSpecificFailure(ip) {
    if (!isValidIP(ip)) {
      alert("Por favor, introduce una dirección IP válida.");
      return;
    }

    if (!ALLOWED_IPS.includes(ip)) {
      alert(
        "Error: La IP debe estar en la lista de permitidas para avanzar a q2. Agregue 192.168.1.24 a la lista."
      );
      return;
    }

    // Deshabilitar botones durante la ejecución
    failureSequenceButton.disabled = true;
    fullSequenceButton.disabled = true;
    failureSequenceButton.textContent = "Simulando Fallo...";

    currentMonitoredIP = ip;
    let currentState;

    // Limpiar o inicializar el estado
    if (activeConnections[ip]) {
      delete activeConnections[ip];
      const index = registeredIPs.indexOf(ip);
      if (index > -1) {
        registeredIPs.splice(index, 1);
      }
    }
    registeredIpsCountElement.textContent = registeredIPs.length;

    updateAutomataMonitor(
      ip,
      { state: "q0", attempts: 0, description: "Esperando SYN" },
      "q0",
      "q0",
      "",
      "INIT"
    );
    await new Promise((resolve) => setTimeout(resolve, 800));
    
    // ⭐️ CORRECCIÓN APLICADA AQUÍ ⭐️
    // Inicialización de IP permitida sin log de INITIAL_CHECK
    // Esto asegura que la IP esté en activeConnections antes de enviar el SYN
    if (!activeConnections.hasOwnProperty(ip)) {
        processPacket(ip, "INITIAL_CHECK", true); // Inicializa a q0 sin log
    }

    // 1. SYN (q0 -> q1)
    currentState = processPacket(ip, "SYN", true);
    await new Promise((resolve) => setTimeout(resolve, 800));

    // 2. ACK (q1 -> q2)
    currentState = processPacket(ip, "ACK", true);
    await new Promise((resolve) => setTimeout(resolve, 800));

    if (currentState.state !== "q2") {
      console.error("No se pudo alcanzar el estado q2.");
      // Si falla en los pasos iniciales, se deshabilita
      failureSequenceButton.disabled = false;
      fullSequenceButton.disabled = false;
      failureSequenceButton.textContent =
        "Simular Fallo: SYN -> ACK -> 3x Fallo -> q5";
      return;
    }

    // 3. Simular Fallos: 3 paquetes SYN inesperados (para ir a q5)
    console.log(`IP ${ip} en estado q2. Iniciando 3 fallos.`);

    const failureSequence = ["SYN", "SYN", "SYN"]; // SYN lleva a q5 desde q2

    for (const packet of failureSequence) {
      if (currentState.state === "q5") break; // Si ya fue bloqueado, parar

      // Usamos processPacket, que manejará el conteo de intentos o la transición directa a q5
      currentState = processPacket(ip, packet, true);
      await new Promise((resolve) => setTimeout(resolve, 800));
    }

    // El estado final debería ser q5
    if (currentState.state === "q5") {
      console.log(`Simulación de Fallo completada. IP ${ip} BLOQUEADA en q5.`);
    } else {
      console.warn(`Simulación de Fallo finalizada. IP ${ip} no alcanzó q5.`);
    }

    // Volver a habilitar el botón
    failureSequenceButton.disabled = false;
    fullSequenceButton.disabled = false;
    failureSequenceButton.textContent =
      "Simular Fallo: SYN -> ACK -> 3x Fallo -> q5";
    ipInput.value = "";
  } // --- Inicialización y Event Listeners ---

  highlightAutomata("q0", "q0", "");
  currentIpElement.textContent = "NINGUNA IP";
  currentStateElement.textContent = "q0";
  currentDescriptionElement.textContent = "Esperando conexión SYN (q0)";
  registeredIpsCountElement.textContent = registeredIPs.length; // Modificar: Agregar event listener al nuevo botón principal

  if (fullSequenceButton) {
    fullSequenceButton.addEventListener("click", runFullSequence);
  }

  // Agregar event listener al nuevo botón de fallo
  if (failureSequenceButton) {
    failureSequenceButton.addEventListener("click", () => {
      ipInput.value = "192.168.1.24"; // Seteamos la IP que debe fallar
      runSpecificFailure(ipInput.value.trim());
    });
  }

  ipInput.addEventListener("change", () => {
    const ip = ipInput.value.trim();
    const connection = activeConnections[ip];

    if (connection) {
      currentMonitoredIP = ip;
      currentIpElement.textContent = ip;
      currentStateElement.textContent = connection.state;
      currentStateElement.className = `active-state ${
        connection.state === "q5" ? "blocked-state" : "active-state"
      }`;
      currentDescriptionElement.textContent = connection.description;
      highlightAutomata(connection.state, connection.state, "");
    } else {
      // Si no está en activeConnections, está en q0 (inicial) o fue cerrada/bloqueada.
      currentMonitoredIP = ip; // Monitorear esta IP
      currentIpElement.textContent = ip;
      currentStateElement.textContent = "q0";
      currentStateElement.className = "active-state";
      currentDescriptionElement.textContent = ALLOWED_IPS.includes(ip)
        ? "IP disponible. Estado: q0 (Esperando SYN)"
        : "IP no registrada. Estado: q0 (Esperando SYN)";
      highlightAutomata("q0", "q0", "");
    }
  });
});