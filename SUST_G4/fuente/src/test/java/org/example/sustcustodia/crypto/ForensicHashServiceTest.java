package org.example.sustcustodia.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.LinkedHashMap;
import java.util.Map;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.example.sustcustodia.exception.ForensicValidationException;
import org.junit.jupiter.api.Test;

class ForensicHashServiceTest {

    private final ForensicHashService hashService = new ForensicHashService(new ObjectMapper());

    @Test
    void canonicalizesRfc8785NumberAndPropertyOrderingVector() {
        String input = """
            {"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],
             "b":2,"a":1}
            """;

        assertEquals(
            "{\"a\":1,\"b\":2,\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27]}",
            hashService.canonicalizeJson(input)
        );
        assertEquals(
            "{\"a\":\"é\",\"z\":\"€\"}",
            hashService.canonicalizeJson("{\"z\":\"\\u20ac\",\"a\":\"\\u00e9\"}")
        );
    }

    @Test
    void initialChainHashMatchesFixedUtf8AndDomainSeparationVector() {
        String contentHash = "a".repeat(64);

        assertEquals(
            "4746ee295f41ad7074b4edfb31bd0a2554ca7e8333dd12e326ad4741cdb98037",
            hashService.initialChainHash(
                "00000000-0000-4000-8000-000000000001",
                contentHash
            )
        );
        assertEquals(
            "97e23b96b8495589bf43cc93a39a8f07f851a8fb23ff1303a5af8179ac0bb473",
            hashService.custodyEventHash(new CustodyEventHashInput(
                1,
                "00000000-0000-4000-8000-000000000002",
                "00000000-0000-4000-8000-000000000001",
                contentHash,
                1,
                "RECEPCION",
                "Initial registration",
                null,
                null,
                "00000000-0000-4000-8000-000000000003",
                "Custodian One",
                "00000000-0000-4000-8000-000000000004",
                "2026-01-02T03:04:05.006Z",
                "2026-01-02T03:04:06.007Z",
                "4746ee295f41ad7074b4edfb31bd0a2554ca7e8333dd12e326ad4741cdb98037"
            ))
        );

        Map<String, Object> utf8Fields = new LinkedHashMap<>();
        utf8Fields.put("z", "\u20ac");
        utf8Fields.put("a", "\u00e9");
        assertEquals(
            "bac1a246243b71cff00e5a8219ac20735827f7c8a6e155a5eca859cf3f257f71",
            hashService.hashCanonicalObject("SUST-CC/TEST/v1", utf8Fields)
        );
    }

    @Test
    void rejectsNonNfcTextBeforeHashing() {
        assertThrows(
            ForensicValidationException.class,
            () -> hashService.initialChainHash("e\u0301", "a".repeat(64))
        );
    }
}
