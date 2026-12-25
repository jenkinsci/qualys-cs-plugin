package com.qualys.plugins.containerSecurity;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;

import com.qualys.plugins.containerSecurity.config.QualysGlobalConfig;
import hudson.ExtensionList;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.regex.Pattern;
import org.htmlunit.html.HtmlForm;
import org.htmlunit.html.HtmlInput;
import org.htmlunit.html.HtmlPage;
import org.htmlunit.html.HtmlSelect;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class CspCompatibilityTest {

    private static final Pattern INLINE_SCRIPT_PATTERN =
            Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern INLINE_HANDLER_PATTERN =
            Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

    @Test
    void globalConfigExternalJsInitializesAndHandlesChanges(JenkinsRule j) throws Exception {
        QualysGlobalConfig globalConfig = ExtensionList.lookupSingleton(QualysGlobalConfig.class);
        globalConfig.setExcludeBy("qid");
        globalConfig.setExcludeList("12345");
        globalConfig.setCvssVersion("3");
        globalConfig.setCvssThreshold("7.5");
        globalConfig.save();

        try (JenkinsRule.WebClient webClient = j.createWebClient()) {
            HtmlPage configurePage = webClient.goTo("configure");
            webClient.waitForBackgroundJavaScript(1000);
            HtmlForm form = configurePage.getFormByName("config");

            HtmlSelect cvssVersion = form.getSelectByName("cvssVersion");
            assertThat(cvssVersion.getSelectedOptions().get(0).getValueAttribute(), is("3"));

            HtmlSelect excludeBy = form.getSelectByName("excludeBy");
            assertThat(excludeBy.getSelectedOptions().get(0).getValueAttribute(), is("qid"));

            cvssVersion.setSelectedAttribute("2", true);
            HtmlInput cvssThreshold = form.getInputByName("cvssThreshold");
            assertThat(cvssThreshold.getValue(), is("0.0"));

            excludeBy.setSelectedAttribute("cve", true);
            HtmlInput excludeList = form.getInputByName("excludeList");
            assertThat(excludeList.getValue(), is(""));
        }
    }

    @Test
    void jellyAndJsResourcesAreCspCompliant(JenkinsRule j) throws Exception {
        List<String> resourcePaths = List.of(
                "/com/qualys/plugins/containerSecurity/config/QualysGlobalConfig/config.jelly",
                "/com/qualys/plugins/containerSecurity/GetImageVulnsNotifier/config.jelly",
                "/com/qualys/plugins/containerSecurity/report/ReportAction/index.jelly",
                "/com/qualys/plugins/containerSecurity/config/QualysGlobalConfig/config.js",
                "/com/qualys/plugins/containerSecurity/GetImageVulnsNotifier/config.js");

        for (String path : resourcePaths) {
            try (InputStream stream = GetImageVulnsNotifier.class.getResourceAsStream(path)) {
                assertThat("Missing resource " + path, stream, is(notNullValue()));
                if (path.endsWith(".jelly")) {
                    String content = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
                    assertThat("Inline <script> found in " + path, INLINE_SCRIPT_PATTERN.matcher(content).find(), is(false));
                    assertThat("Inline event handler found in " + path, INLINE_HANDLER_PATTERN.matcher(content).find(), is(false));
                    assertThat("CSP header override found in " + path, content, not(containsString("Content-Security-Policy")));
                }
            }
        }
        assertThat(j.jenkins.getDescriptorOrDie(GetImageVulnsNotifier.class), is(notNullValue()));
    }
}
