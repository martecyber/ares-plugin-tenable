package com.martecyber.plugins.tenable;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.martecyber.ares.imports.ParsedDetection;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class TenableVulnParserTest {

    private final ObjectMapper mapper = new ObjectMapper();

    private com.martecyber.ares.imports.ParseResult parse(String json) throws Exception {
        return new TenableVulnParser(mapper).parseVulns(List.of(mapper.readTree(json)));
    }

    private static String vuln(int port, String state, String modification) {
        return """
            {"asset":{"ipv4":"10.0.0.1","uuid":"u-1"},"plugin":{"id":57582,"name":"Self-Signed Certificate"},
             "port":{"port":%d,"protocol":"TCP"},"severity":"medium","state":"%s","severity_modification_type":"%s"}"""
            .formatted(port, state, modification);
    }

    @Test
    void eachPortIsItsOwnDetectionOnTheServiceIdentifiedByTheHost() throws Exception {
        var detections = parse("[" + vuln(443, "OPEN", "NONE") + "," + vuln(8443, "FIXED", "NONE") + "]").getDetections();

        ParsedDetection first = detections.get(0);
        assertEquals("10.0.0.1:443/tcp", first.getAssetIdentifier());
        assertEquals("host-10.0.0.1", first.getIdentityAssetIdentifier());
        assertEquals("host-10.0.0.1", first.getAffectsIdentifier());
        assertEquals("port:443/tcp", first.getDedupDiscriminator());
        assertEquals("port:8443/tcp", detections.get(1).getDedupDiscriminator());
        assertTrue(detections.get(1).isFixed());
    }

    @Test
    void descriptionIsThePluginDescriptionFollowedByItsSolution() throws Exception {
        String json = """
            [{"asset":{"ipv4":"10.0.0.1"},"plugin":{"id":1,"name":"P","synopsis":"short","description":"Full text.","solution":"Upgrade."},
              "port":{"port":0},"severity":"low","state":"OPEN"},
             {"asset":{"ipv4":"10.0.0.1"},"plugin":{"id":2,"name":"Q","synopsis":"only synopsis"},
              "port":{"port":0},"severity":"low","state":"OPEN"}]""";
        var detections = parse(json).getDetections();
        assertEquals("Full text.\n\nSolution: Upgrade.", detections.get(0).getDescription());
        assertEquals("only synopsis", detections.get(1).getDescription());
    }

    @Test
    void aHostWithOnlyFixedFindingsStillResolves() throws Exception {
        var result = parse("[" + vuln(443, "FIXED", "NONE") + "]");

        assertTrue(result.getAssets().stream().anyMatch(a -> "host-10.0.0.1".equals(a.getIdentifier())));
    }

    @Test
    void withoutPortTheDetectionStaysOnTheHost() throws Exception {
        ParsedDetection d = parse("[" + vuln(0, "OPEN", "NONE") + "]").getDetections().get(0);

        assertEquals("host-10.0.0.1", d.getAssetIdentifier());
        assertNull(d.getDedupDiscriminator());
    }

    @Test
    void acceptRulesAreImportedUnlessTheFindingIsFixed() throws Exception {
        var detections = parse("[" + vuln(443, "OPEN", "ACCEPTED") + "," + vuln(444, "FIXED", "accepted") + ","
            + vuln(445, "OPEN", "RECASTED") + "]").getDetections();

        assertTrue(detections.get(0).isAccepted());
        assertTrue(detections.get(1).isFixed());
        assertEquals("open", detections.get(2).getState());
    }

    @Test
    void lastFoundIsTheLastDetectionDate() throws Exception {
        ParsedDetection d = parse("[{\"asset\":{\"ipv4\":\"10.0.0.1\"},\"plugin\":{\"id\":1},\"last_found\":\"2026-01-31T10:00:00.123Z\"}]")
            .getDetections().get(0);

        assertEquals(java.time.OffsetDateTime.parse("2026-01-31T10:00:00.123Z"), d.getLastSeen());
    }
}
