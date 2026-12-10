(function () {
  "use strict";

  var PANEL_EMPTY = "Selecione um nó ou uma aresta do grafo.";
  var CROWN_COLORS = {
    "cluster-admin": "#ef4444",
    "secrets:kube-system": "#f97316",
    "node-access": "#eab308"
  };
  var DEFAULT_CROWN_COLOR = "#94a3b8";
  var TYPE_LABELS = {
    start: "Sujeito inicial",
    identity: "Identidade intermediária",
    crown: "Crown jewel"
  };

  function makeEl(tag, className, text) {
    var element = document.createElement(tag);
    if (className) {
      element.className = className;
    }
    if (text !== undefined && text !== null) {
      element.textContent = String(text);
    }
    return element;
  }

  function levelFor(crownKey) {
    if (crownKey === "cluster-admin") {
      return "critical";
    }
    if (crownKey === "secrets:kube-system") {
      return "high";
    }
    if (crownKey === "node-access") {
      return "medium";
    }
    return "low";
  }

  function resetPanel(panel) {
    panel.replaceChildren(makeEl("p", "panel-empty", PANEL_EMPTY));
  }

  function appendField(panel, label, value, extraClass) {
    var wrapper = makeEl("div", "panel-field");
    wrapper.appendChild(makeEl("span", "panel-label", label));
    var body = makeEl(
      "div",
      extraClass ? "panel-value " + extraClass : "panel-value",
      value
    );
    wrapper.appendChild(body);
    panel.appendChild(wrapper);
  }

  function showNode(panel, node) {
    var type = node.data("type") || "identity";
    panel.replaceChildren();
    panel.appendChild(makeEl("p", "panel-title", TYPE_LABELS[type] || "Nó"));
    panel.appendChild(makeEl("p", "panel-subject", node.data("label")));

    if (type === "crown") {
      var crownKey = node.data("crown") || "";
      panel.appendChild(
        makeEl("span", "badge crown-" + levelFor(crownKey), crownKey)
      );
      if (node.data("detail")) {
        appendField(panel, "detalhe", node.data("detail"));
      }
    }
    appendField(panel, "id", node.id(), "panel-code");
  }

  function showEdge(panel, edge, cy) {
    panel.replaceChildren();
    panel.appendChild(makeEl("p", "panel-title", "Passo do caminho"));
    panel.appendChild(
      makeEl(
        "p",
        "panel-subject",
        (edge.data("primitive") || "") + " · " + (edge.data("title") || "")
      )
    );
    appendField(panel, "primitivo", edge.data("primitive"), "panel-code");
    appendField(panel, "título", edge.data("title"));
    appendField(panel, "ganho", edge.data("detail"));
    appendField(panel, "evidência", edge.data("evidence"), "panel-code");
    if (edge.data("conditional_reason")) {
      appendField(
        panel,
        "condição",
        edge.data("conditional_reason"),
        "panel-conditional"
      );
    }

    var sourceId = edge.data("source");
    var targetId = edge.data("target");
    var sourceNode = cy.getElementById(sourceId);
    var targetNode = cy.getElementById(targetId);
    appendField(
      panel,
      "origem",
      sourceNode.nonempty() ? sourceNode.data("label") : sourceId
    );
    appendField(
      panel,
      "destino",
      targetNode.nonempty() ? targetNode.data("label") : targetId
    );
  }

  function clearHighlight(cy) {
    cy.elements().removeClass("dimmed").removeClass("focused").unselect();
  }

  function focusNode(cy, node) {
    clearHighlight(cy);
    cy.elements().addClass("dimmed");
    node.removeClass("dimmed").addClass("focused").select();
    node.connectedEdges().removeClass("dimmed").select();
    node.neighborhood("node").removeClass("dimmed");
  }

  function focusEdge(cy, edge) {
    clearHighlight(cy);
    cy.elements().addClass("dimmed");
    edge.removeClass("dimmed").addClass("focused").select();
    edge.source().removeClass("dimmed");
    edge.target().removeClass("dimmed");
  }

  function renderLegend(container, nodes) {
    if (!container) {
      return;
    }
    container.replaceChildren();

    var crowns = {};
    var types = {};
    nodes.forEach(function (node) {
      types[node.type] = true;
      if (node.type === "crown" && node.crown) {
        crowns[node.crown] = true;
      }
    });

    var items = [];
    if (types.start) {
      items.push({ label: "sujeito inicial", color: "#38bdf8" });
    }
    if (types.identity) {
      items.push({ label: "identidade intermediária", color: "#a78bfa" });
    }
    Object.keys(crowns)
      .sort()
      .forEach(function (key) {
        items.push({
          label: key,
          color: CROWN_COLORS[key] || DEFAULT_CROWN_COLOR
        });
      });

    items.forEach(function (item) {
      var wrapper = makeEl("span", "legend-item");
      var swatch = makeEl("span", "legend-swatch");
      swatch.style.backgroundColor = item.color;
      wrapper.appendChild(swatch);
      wrapper.appendChild(makeEl("span", null, item.label));
      container.appendChild(wrapper);
    });
  }

  function buildElements(data) {
    var elements = [];
    data.nodes.forEach(function (node) {
      elements.push({
        data: {
          id: node.id,
          label: node.label,
          type: node.type,
          crown: node.crown || "",
          detail: node.detail || ""
        }
      });
    });
    data.edges.forEach(function (edge) {
      elements.push({
        data: {
          id: edge.id,
          source: edge.source,
          target: edge.target,
          label: edge.primitive,
          primitive: edge.primitive,
          title: edge.title,
          detail: edge.detail || "",
          evidence: edge.evidence,
          conditional_reason: edge.conditional_reason || ""
        }
      });
    });
    return elements;
  }

  function graphStyle() {
    return [
      {
        selector: "node",
        style: {
          "font-family":
            "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', sans-serif",
          "font-size": 9,
          color: "#e2e8f0",
          "text-valign": "bottom",
          "text-halign": "center",
          "text-margin-y": 5,
          "text-wrap": "wrap",
          "text-max-width": "160px",
          label: "data(label)",
          "border-width": 2,
          "border-color": "#0b1120"
        }
      },
      {
        selector: 'node[type = "start"]',
        style: {
          "background-color": "#38bdf8",
          shape: "round-rectangle",
          width: 46,
          height: 26
        }
      },
      {
        selector: 'node[type = "identity"]',
        style: {
          "background-color": "#a78bfa",
          shape: "ellipse",
          width: 28,
          height: 28
        }
      },
      {
        selector: 'node[type = "crown"]',
        style: {
          shape: "hexagon",
          width: 50,
          height: 50,
          "border-width": 3,
          "border-color": "#f8fafc"
        }
      },
      {
        selector: 'node[crown = "cluster-admin"]',
        style: { "background-color": "#ef4444" }
      },
      {
        selector: 'node[crown = "secrets:kube-system"]',
        style: { "background-color": "#f97316" }
      },
      {
        selector: 'node[crown = "node-access"]',
        style: { "background-color": "#eab308" }
      },
      {
        selector: "edge",
        style: {
          width: 1.5,
          "line-color": "#475569",
          "target-arrow-color": "#64748b",
          "target-arrow-shape": "triangle",
          "arrow-scale": 0.85,
          "curve-style": "bezier",
          label: "data(label)",
          "font-size": 8,
          color: "#cbd5e1",
          "text-rotation": "autorotate",
          "text-background-color": "#0b1120",
          "text-background-opacity": 0.85,
          "text-background-padding": 2
        }
      },
      {
        selector: ".dimmed",
        style: { opacity: 0.12 }
      },
      {
        selector: ".focused",
        style: {
          "border-width": 3,
          "border-color": "#f8fafc"
        }
      }
    ];
  }

  function showLoadError(container, message) {
    container.replaceChildren(
      makeEl("p", "panel-empty", message)
    );
  }

  function main() {
    var container = document.getElementById("cy");
    var panel = document.getElementById("panel");
    var legend = document.getElementById("legend");
    if (!container || !panel) {
      return;
    }

    fetch("/graph.json", { headers: { Accept: "application/json" } })
      .then(function (response) {
        if (!response.ok) {
          throw new Error("HTTP " + response.status);
        }
        return response.json();
      })
      .then(function (data) {
        renderLegend(legend, data.nodes || []);

        if (!data.nodes || data.nodes.length === 0) {
          container.textContent =
            "Nenhum caminho de escalada para exibir no grafo.";
          return;
        }
        if (!window.cytoscape) {
          container.textContent =
            "Cytoscape.js não foi carregado; use a lista de caminhos abaixo.";
          return;
        }

        var cy = window.cytoscape({
          container: container,
          elements: buildElements(data),
          style: graphStyle(),
          layout: {
            name: "breadthfirst",
            directed: true,
            padding: 30,
            spacingFactor: 1.2,
            animate: false
          },
          wheelSensitivity: 0.2,
          minZoom: 0.15,
          maxZoom: 3,
          boxSelectionEnabled: false
        });

        cy.on("tap", "node", function (event) {
          var node = event.target;
          focusNode(cy, node);
          showNode(panel, node);
        });

        cy.on("tap", "edge", function (event) {
          var edge = event.target;
          focusEdge(cy, edge);
          showEdge(panel, edge, cy);
        });

        cy.on("tap", function (event) {
          if (event.target === cy) {
            clearHighlight(cy);
            resetPanel(panel);
          }
        });

        window.addEventListener("resize", function () {
          cy.resize();
        });
      })
      .catch(function (error) {
        showLoadError(
          container,
          "Falha ao carregar /graph.json: " + error.message
        );
      });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", main);
  } else {
    main();
  }
})();
