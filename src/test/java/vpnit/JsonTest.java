package vpnit;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class JsonTest {
    @Test
    void parsesTheShapesTokensUse() {
        Map<String, Object> m = Json.object("""
                {"s":"a\\"b\\\\c\\u00e9\\n","n":42,"neg":-7,"d":1.5e2,"t":true,"f":false,"z":null,
                 "l":["x",1,{"k":[]}],"cognito:groups":["vpn-users"]}""");
        assertEquals("a\"b\\cé\n", m.get("s"));
        assertEquals(42L, m.get("n"));
        assertEquals(-7L, m.get("neg"));
        assertEquals(150.0, m.get("d"));
        assertEquals(true, m.get("t"));
        assertEquals(false, m.get("f"));
        assertTrue(m.containsKey("z"));
        assertNull(m.get("z"));
        assertEquals(List.of("vpn-users"), m.get("cognito:groups"));
        assertEquals(Map.of("k", List.of()), ((List<?>) m.get("l")).get(2));
    }

    @Test
    void rejectsMalformedInput() {
        for (String bad : new String[] {"", "{", "{\"a\":}", "{\"a\":1,}", "[1 2]", "{\"a\":1} x", "{'a':1}", "\"\\x\"", "tru", "01"}) {
            assertThrows(IllegalArgumentException.class, () -> Json.parse(bad), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> Json.object("[1]"), "not an object");
    }
}
