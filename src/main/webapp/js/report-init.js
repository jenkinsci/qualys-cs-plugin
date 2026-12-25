(function () {
    "use strict";

    function initReport() {
        var dataEl = document.getElementById("qualys-cs-report-data");
        if (!dataEl) {
            return;
        }
        var reportJson = dataEl.getAttribute("data-report-object");
        if (!reportJson) {
            return;
        }
        var reportObject = JSON.parse(reportJson);
        var imageName = dataEl.getAttribute("data-image-name") || "";

        jQuery(".summary-title #tooltip-title").text("\u00a0 " + imageName);
        jQuery(".summary-title .tooltip-text").text(imageName);
        jQuery("#imageId").text(reportObject.imageId || "");

        jQuery("#vulnerabilities").hide();
        jQuery("#installed-softwares").hide();
        jQuery("#layers").hide();

        jQuery(".left-pill-item").on("click", function () {
            var selected = jQuery(this).hasClass("selected");
            if (!selected) {
                jQuery(".left-pill-item").removeClass("selected");
                window.scrollTo(0, 0);
                jQuery(".reports-main-content").hide();
                jQuery(this).addClass("selected");
                if (jQuery(this).hasClass("vulns")) {
                    jQuery("#vulnerabilities").show();
                }
                if (jQuery(this).hasClass("summary")) {
                    jQuery("#build-summary").show();
                }
                if (jQuery(this).hasClass("softwares")) {
                    jQuery("#installed-softwares").show();
                }
                if (jQuery(this).hasClass("layers")) {
                    jQuery("#layers").show();
                }
            }
        });

        showReportsPage(reportObject);
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initReport);
    } else {
        initReport();
    }
})();
