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

    function initNotifier(marker) {
        var scope = marker.closest("[descriptorid], form, .hetero-list-container > div") || document;
        var excludeBy = marker.getAttribute("data-exclude-by") || "";
        var cvssVersion = marker.getAttribute("data-cvss-version") || "";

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

        var potential = findField(scope, "isPotentialVulnsToBeChecked", null);
        if (potential && !potential.dataset.qualysSpaced) {
            potential.dataset.qualysSpaced = "true";
            potential.insertAdjacentHTML("beforebegin", "\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0");
        }

        var exclude = findField(scope, "isExcludeConditions", null);
        if (exclude && !exclude.dataset.qualysSpaced) {
            exclude.dataset.qualysSpaced = "true";
            exclude.insertAdjacentHTML("beforebegin", "\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0");
            var e = document.createElement("div");
            e.textContent = "\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 \u00a0 Configure either QIDs or CVEs in below fields which should be ignored while evaluating failure conditions.";
            var m = exclude.nextElementSibling;
            if (m != null) {
                for (var i = m.children.length; i > 0; i--) {
                    m.removeChild(m.lastChild);
                }
                m.appendChild(e);
            }
        }

        var checkbx1 = findField(scope, "useGlobalConfig", null);
        var checkbx2 = findField(scope, "useLocalConfig", null);
        if (checkbx1 && checkbx2 && !checkbx2.checked && !checkbx1.checked) {
            checkbx1.checked = true;
        }

        function updateApiServer() {
            var platformEl = findField(scope, "platform", "platform");
            if (!platformEl) {
                return;
            }
            var apiServerEl = findField(scope, "apiServer", "apiServer");
            var apiServerRow = apiServerEl ? (apiServerEl.closest(".jenkins-form-item, tr") || (apiServerEl.parentNode ? apiServerEl.parentNode.parentNode : null)) : null;
            if (!apiServerRow) {
                return;
            }
            apiServerRow.style.display = "none";
            if (!platformEl.dataset.qualysPlatformListener) {
                platformEl.dataset.qualysPlatformListener = "true";
                platformEl.addEventListener("change", function () {
                    apiServerRow.style.display = this.value === "PCP" ? "table-row" : "none";
                });
            }
        }

        function configClicked() {
            if (!checkbx1 || !checkbx2) {
                return;
            }
            if (checkbx2.checked) {
                updateApiServer();
            }
            if (this === checkbx2 || (this.id && this.id === checkbx2.id)) {
                if (!checkbx2.checked) {
                    checkbx2.checked = true;
                    if (typeof updateOptionalBlock === "function") {
                        updateOptionalBlock(this, true);
                    }
                } else {
                    checkbx1.checked = false;
                    checkbx2.checked = true;
                    return false;
                }
            }
            if (this === checkbx1 || (this.id && this.id === checkbx1.id)) {
                checkbx2.checked = false;
                if (typeof updateOptionalBlock === "function") {
                    updateOptionalBlock(checkbx2, true);
                }
                checkbx1.checked = true;
                return false;
            }
        }

        if (checkbx1 && checkbx2) {
            checkbx1.addEventListener("click", configClicked, false);
            checkbx2.addEventListener("click", configClicked, false);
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

        updateApiServer();
    }

    if (typeof Behaviour !== "undefined" && Behaviour.specify) {
        Behaviour.specify(".qualys-cs-notifier-config", "qualys-cs-notifier", 0, initNotifier);
    } else {
        document.addEventListener("DOMContentLoaded", function () {
            document.querySelectorAll(".qualys-cs-notifier-config").forEach(initNotifier);
        });
    }
})();
