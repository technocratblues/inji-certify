package io.mosip.certify.advice;

import io.mosip.certify.core.exception.CertifyException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.context.support.StaticMessageSource;
import org.springframework.http.HttpInputMessage;
import org.springframework.http.HttpOutputMessage;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.AbstractHttpMessageConverter;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.test.web.servlet.setup.StandaloneMockMvcBuilder;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AcceptHeaderNegotiationReproTest {

    // Header Mimoto sends for endpoints that return objects.
    static final String MIMOTO =
            "application/xml, text/xml, application/json, application/*+xml, application/*+json";
    static final String JSON_FIRST =
            "application/json, application/xml, text/xml, application/*+json, application/*+xml";
    static final String JWT = "application/jwt";

    // "real" uses whatever converters this module's classpath registers; "stub" forces an XML
    // converter ahead of Jackson to show what would happen if one were present at runtime.
    private MockMvc realPlain;
    private MockMvc realPinned;
    private MockMvc realNoAdvice;
    private MockMvc stubPlain;
    private MockMvc stubPinned;

    @BeforeEach
    void setUp() {
        ExceptionHandlerAdvice pinned = new ExceptionHandlerAdvice();
        ReflectionTestUtils.setField(pinned, "messageSource", new StaticMessageSource());

        realPlain = build(new PlainAdvice(), false);
        realPinned = build(pinned, false);
        realNoAdvice = build(null, false);
        stubPlain = build(new PlainAdvice(), true);
        stubPinned = build(pinned, true);
    }

    private MockMvc build(Object advice, boolean stubXml) {
        StandaloneMockMvcBuilder builder = MockMvcBuilders.standaloneSetup(new Probe());
        if (advice != null) {
            builder.setControllerAdvice(advice);
        }
        if (stubXml) {
            builder.setMessageConverters(new StubXmlConverter(), new MappingJackson2HttpMessageConverter());
        }
        return builder.build();
    }

    @ParameterizedTest
    @ValueSource(strings = {MIMOTO, JSON_FIRST})
    void produces_success_isJsonWhateverTheOrder(String accept) throws Exception {
        realPlain.perform(get("/produces").header("Accept", accept))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON));
        stubPlain.perform(get("/produces").header("Accept", accept))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON));
    }

    @Test
    void produces_unmatchedAccept_is406BeforeTheControllerRuns() throws Exception {
        realNoAdvice.perform(get("/produces").header("Accept", JWT))
                .andExpect(status().isNotAcceptable());
    }

    @ParameterizedTest
    @ValueSource(strings = {MIMOTO, JSON_FIRST, JWT, "application/xml", "*/*"})
    void produces_error_withPinnedAdvice_isJsonForAnyAccept(String accept) throws Exception {
        realPinned.perform(get("/produces-fail").header("Accept", accept))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON));
        stubPinned.perform(get("/produces-fail").header("Accept", accept))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON));
    }

    // Only holds when an XML converter sits ahead of Jackson; shows why order matters there.
    @Test
    void withXmlConverter_unpinnedResponsesFollowAcceptOrder() throws Exception {
        stubPlain.perform(get("/open").header("Accept", MIMOTO))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_XML));
        stubPlain.perform(get("/open").header("Accept", JSON_FIRST))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON));
        stubPlain.perform(get("/produces-fail").header("Accept", MIMOTO))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_XML));
        stubPlain.perform(get("/produces-fail").header("Accept", JSON_FIRST))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON));
    }

    // No assertions: prints what this module's real converters do, which is the evidence we need.
    @Test
    void matrix() {
        Map<String, MockMvc> setups = new LinkedHashMap<>();
        setups.put("real-plain", realPlain);
        setups.put("real-pinned", realPinned);
        setups.put("stub-plain", stubPlain);
        setups.put("stub-pinned", stubPinned);

        for (Map.Entry<String, MockMvc> mvc : setups.entrySet()) {
            for (String path : List.of("/produces", "/produces-fail", "/open")) {
                for (String accept : List.of(MIMOTO, JSON_FIRST, JWT, "application/xml", "*/*")) {
                    String outcome;
                    try {
                        MockHttpServletResponse r = mvc.getValue().perform(get(path).header("Accept", accept))
                                .andReturn().getResponse();
                        outcome = r.getStatus() + " " + r.getContentType();
                    } catch (Exception e) {
                        outcome = "EXC " + e.getClass().getSimpleName();
                    }
                    System.out.printf("MATRIX %-12s %-15s %-80s -> %s%n", mvc.getKey(), path, accept, outcome);
                }
            }
        }
    }

    @RestController
    static class Probe {
        @GetMapping(value = "/produces", produces = "application/json")
        Map<String, String> produces() {
            return Map.of("k", "v");
        }

        @GetMapping(value = "/produces-fail", produces = "application/json")
        Map<String, String> producesFail() {
            throw new CertifyException("test_error", "forced failure");
        }

        @GetMapping("/open")
        Map<String, String> open() {
            return Map.of("k", "v");
        }
    }

    // Same shape as the advice before JSON pinning: returns a body and leaves Content-Type to negotiation.
    @ControllerAdvice
    static class PlainAdvice {
        @ExceptionHandler(Exception.class)
        ResponseEntity<Map<String, String>> handle(Exception ex) {
            return ResponseEntity.ok(Map.of("error", ex.getClass().getSimpleName()));
        }
    }

    static class StubXmlConverter extends AbstractHttpMessageConverter<Object> {
        StubXmlConverter() {
            super(MediaType.APPLICATION_XML);
        }

        @Override
        protected boolean supports(Class<?> clazz) {
            return true;
        }

        @Override
        protected Object readInternal(Class<?> clazz, HttpInputMessage input) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected void writeInternal(Object body, HttpOutputMessage output) throws IOException {
            output.getBody().write("<xml/>".getBytes());
        }
    }
}