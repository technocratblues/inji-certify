package io.mosip.certify.config;

import io.mosip.certify.advice.ExceptionHandlerAdvice;
import io.mosip.certify.core.config.LocalAuthenticationEntryPoint;
import io.mosip.certify.core.dto.ParsedAccessToken;
import io.mosip.certify.dpop.DpopProofValidator;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.junit4.SpringRunner;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Drives the real SecurityFilterChain with XML-first Accept headers (as Mimoto sends) and
 * checks that every error family, not just controller errors, comes back as JSON.
 */
@RunWith(SpringRunner.class)
@WebMvcTest(SecurityConfigAccessDeniedIntegrationTest.ProbeController.class)
@Import({SecurityConfig.class, ExceptionHandlerAdvice.class, LocalAuthenticationEntryPoint.class})
// Any profile except "test": SecurityConfig is excluded under it.
@ActiveProfiles("security-it")
@TestPropertySource(properties = {
        "server.servlet.path=/v1/certify",
        "mosip.certify.integration.scan-base-package=io.mosip.certify",
        "mosip.certify.security.auth.post-urls={}",
        "mosip.certify.security.auth.put-urls={}",
        "mosip.certify.security.auth.get-urls={}",
        "mosip.certify.domain.url=http://localhost:8090",
        "mosip.certify.authn.issuer-uri=http://localhost:0",
        "mosip.certify.authn.jwk-set-uri=http://localhost:0/jwks.json",
        "mosip.certify.authn.allowed-audiences={ 'http://localhost:8090/v1/certify/issuance/credential' }",
        "mosip.certify.authn.filter-urls={ '/v1/certify/issuance/credential' }",
        "mosip.certify.security.ignore-auth-urls=/probe/**,/open/**,/issuance/**,/oauth/**",
        "mosip.certify.security.ignore-csrf-urls=/open/**,/oauth/**,/issuance/**"
})
public class SecurityConfigAccessDeniedIntegrationTest {

    private static final String[] ACCEPT_HEADERS = {
            "application/xml",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "application/xml, text/xml, application/json, application/*+xml, application/*+json"
    };

    @Autowired
    private MockMvc mockMvc;

    // The web slice also builds the token filter, which autowires these.
    @MockBean
    private ParsedAccessToken parsedAccessToken;

    @MockBean
    private DpopProofValidator dpopProofValidator;

    @Test
    public void csrfRejection_isJsonWithBearerChallengeForAnyAcceptHeader() throws Exception {
        for (String accept : ACCEPT_HEADERS) {
            mockMvc.perform(post("/probe").header(HttpHeaders.ACCEPT, accept))
                    .andExpect(status().isForbidden())
                    .andExpect(isJson())
                    .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, startsWith("Bearer")))
                    .andExpect(jsonPath("$.errors[0].errorCode").value("FORBIDDEN"))
                    .andExpect(jsonPath("$.errors[0].errorMessage").value("Forbidden"));
        }
    }

    @Test
    public void missingToken_isJsonForAnyAcceptHeader() throws Exception {
        for (String accept : ACCEPT_HEADERS) {
            mockMvc.perform(get("/secured").header(HttpHeaders.ACCEPT, accept))
                    .andExpect(isJson());
        }
    }

    @Test
    public void missingToken_isUnauthorized() throws Exception {
        mockMvc.perform(get("/secured").header(HttpHeaders.ACCEPT, ACCEPT_HEADERS[0]))
                .andExpect(status().isUnauthorized());
    }

    @Test
    public void invalidBearerToken_isJsonUnauthorizedForAnyAcceptHeader() throws Exception {
        for (String accept : ACCEPT_HEADERS) {
            mockMvc.perform(get("/secured")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer not-a-jwt")
                            .header(HttpHeaders.ACCEPT, accept))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, startsWith("Bearer")))
                    .andExpect(isJson())
                    .andExpect(jsonPath("$.errors[0].errorCode").value("UNAUTHORIZED"));
        }
    }

    @Test
    public void issuanceInvalidBearerToken_isJsonUnauthorizedForAnyAcceptHeader() throws Exception {
        String path = "/issuance/credential";

        for (String accept : ACCEPT_HEADERS) {
            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{}")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer invalid-token")
                            .header(HttpHeaders.ACCEPT, accept))
                    .andExpect(status().isUnauthorized())
                    .andExpect(isJson())
                    .andExpect(header().string(
                            HttpHeaders.WWW_AUTHENTICATE, startsWith("Bearer")));
        }
    }
    
    @Test
    public void oauthInvalidBearerToken_isJsonUnauthorizedForAnyAcceptHeader() throws Exception {
        String path = "/oauth/iae";

        for (String accept : ACCEPT_HEADERS) {
            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                            .header(HttpHeaders.AUTHORIZATION, "Bearer invalid-token")
                            .header(HttpHeaders.ACCEPT, accept))
                    .andExpect(status().isUnauthorized())
                    .andExpect(isJson())
                    .andExpect(header().string(
                            HttpHeaders.WWW_AUTHENTICATE, startsWith("Bearer")));
        }
    }


    @Test
    public void validationFailure_isJsonForAnyAcceptHeader() throws Exception {
        for (String accept : ACCEPT_HEADERS) {
            mockMvc.perform(post("/open/validate")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"name\":\"\"}")
                            .header(HttpHeaders.ACCEPT, accept))
                    .andExpect(isJson());
        }
    }

    @Test
    public void unsupportedMediaType_isJsonForAnyAcceptHeader() throws Exception {
        for (String accept : ACCEPT_HEADERS) {
            mockMvc.perform(post("/open/validate")
                            .contentType(MediaType.TEXT_PLAIN)
                            .content("x")
                            .header(HttpHeaders.ACCEPT, accept))
                    .andExpect(isJson());
        }
    }

    @Test
    public void unknownPath_isJsonForAnyAcceptHeader() throws Exception {
        for (String accept : ACCEPT_HEADERS) {
            mockMvc.perform(get("/open/nothing-here").header(HttpHeaders.ACCEPT, accept))
                    .andExpect(isJson());
        }
    }

    private static org.springframework.test.web.servlet.ResultMatcher isJson() {
        return content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON);
    }

    static class ValidatedBody {
        @NotBlank
        public String name;
    }

    @RestController
    static class ProbeController {
        @PostMapping("/probe")
        public String probe() {
            return "ok";
        }

        @PostMapping(value = "/open/validate", consumes = MediaType.APPLICATION_JSON_VALUE)
        public String validate(@Valid @RequestBody ValidatedBody body) {
            return "ok";
        }
    }
}