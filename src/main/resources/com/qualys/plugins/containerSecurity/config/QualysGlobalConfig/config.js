(function () {
    "use strict";

    function findField(scope, name, id) {
        if (id) {
            var byId = scope.querySelector("#" + id);
            if (byId) {
                return byId;
            }
        }
        return scope.querySelector('[name="' + name + '"]')
                || scope.querySelector('[name="_.' + name + '"]')
                || (id ? document.getElementById(id) : null)
                || document.getElementsByName(name)[0]
                || document.getElementsByName("_." + name)[0]
                || null;
    }

    function selectById(scope, id) {
        var el = scope.querySelector("#" + id) || document.getElementById(id);
        if (el) {
            el.selected = true;
        }
    }

    function initGlobalConfig(marker) {
        var scope = marker.closest("form, .jenkins-section") || document;
        var excludeBy = marker.getAttribute("data-exclude-by") || "";
        var cvssVersion = marker.getAttribute("data-cvss-version") || "";

        var useProxy = findField(scope, "useProxy", null);
        if (useProxy && !useProxy.dataset.qualysSpaced) {
            useProxy.dataset.qualysSpaced = "true";
            useProxy.insertAdjacentHTML("beforebegin", "\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0");
        }

        var potential = findField(scope, "isPotentialVulnsToBeChecked", null);
        if (potential && !potential.dataset.qualysSpaced) {
            potential.dataset.qualysSpaced = "true";
            potential.insertAdjacentHTML("beforebegin", "\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0");
        }

        var exclude = findField(scope, "isExcludeConditions", null);
        if (exclude && !exclude.dataset.qualysSpaced) {
            exclude.dataset.qualysSpaced = "true";
            exclude.insertAdjacentHTML("beforebegin", "\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0");
            var e = document.createElement("div");
            e.textContent = "\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 Configure either QIDs or CVEs in below fields which should be ignored while evaluating failure conditions.";
            var m = exclude.nextElementSibling;
            if (m != null) {
                m.appendChild(e);
            }
        }

        var polling = findField(scope, "pollingInterval", null);
        if (polling && polling.value === "") {
            polling.value = 30;
        }
        var timeout = findField(scope, "vulnsTimeout", null);
        if (timeout && timeout.value === "") {
            timeout.value = 600;
        }

        var cvssEl = findField(scope, "cvssVersion", "cvssVersion");
        if (cvssEl) {
            cvssEl.addEventListener("change", function () {
                var thresholdEl = findField(scope, "cvssThreshold", "cvssTextBox");
                if (thresholdEl) {
                    thresholdEl.value = "0.0";
                }
            }, true);
            if (cvssVersion === "2") {
                selectById(scope, "optionCvssV2");
            } else if (cvssVersion === "3") {
                selectById(scope, "optionCvssV3");
            } else if (cvssVersion === "maxOfv2andv3") {
                selectById(scope, "optionCvssV2orV3");
            }
        }

        var excludeByEl = findField(scope, "excludeBy", "excludeBy");
        if (excludeByEl) {
            excludeByEl.addEventListener("change", function () {
                var excludeListEl = findField(scope, "excludeList", null);
                if (excludeListEl) {
                    excludeListEl.value = "";
                }
            }, true);
            if (excludeBy === "cve") {
                selectById(scope, "optionCve");
            } else if (excludeBy === "qid") {
                selectById(scope, "optionQid");
            }
        }

        var platformEl = findField(scope, "platform", "platform");
        var apiServerEl = findField(scope, "apiServer", "apiServer");
        var apiServerRow = apiServerEl ? (apiServerEl.closest(".jenkins-form-item, tr") || (apiServerEl.parentNode ? apiServerEl.parentNode.parentNode : null)) : null;
        if (platformEl && apiServerRow) {
            platformEl.addEventListener("change", function () {
                apiServerRow.style.display = this.value === "PCP" ? "table-row" : "none";
            });
            if (platformEl.value === "PCP") {
                apiServerRow.style.display = "table-row";
            }
        }
    }

    if (typeof Behaviour !== "undefined" && Behaviour.specify) {
        Behaviour.specify(".qualys-cs-global-config", "qualys-cs-global-config", 0, initGlobalConfig);
    } else {
        document.addEventListener("DOMContentLoaded", function () {
            document.querySelectorAll(".qualys-cs-global-config").forEach(initGlobalConfig);
        });
    }
})();
