package cc.cd.lishihai66.dnscheck;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Method;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class NetworkDiagnosticsTest {
    private static Object invokeStatic(String name, Class<?>[] types, Object... args) throws Exception {
        Method method = NetworkDiagnostics.class.getDeclaredMethod(name, types);
        method.setAccessible(true);
        return method.invoke(null, args);
    }

    @Test
    public void parsesCompressedDnsAResponse() throws Exception {
        int id = 0x1234;
        byte[] query = (byte[]) invokeStatic(
                "buildDnsQuery",
                new Class<?>[]{String.class, int.class},
                "whoami.akamai.net",
                id
        );
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        response.write(query);
        byte[] packet = response.toByteArray();
        packet[2] = (byte) 0x81;
        packet[3] = (byte) 0x80;
        packet[6] = 0;
        packet[7] = 1;
        response.reset();
        response.write(packet);
        response.write(new byte[]{
                (byte) 0xc0, 0x0c,
                0x00, 0x01,
                0x00, 0x01,
                0x00, 0x00, 0x00, 0x3c,
                0x00, 0x04,
                0x01, 0x02, 0x03, 0x04
        });
        byte[] bytes = response.toByteArray();
        String result = (String) invokeStatic(
                "parseFirstARecord",
                new Class<?>[]{byte[].class, int.class, int.class},
                bytes,
                bytes.length,
                id
        );
        assertEquals("1.2.3.4", result);
    }

    @Test
    public void rejectsMismatchedDnsTransactionId() throws Exception {
        byte[] query = (byte[]) invokeStatic(
                "buildDnsQuery",
                new Class<?>[]{String.class, int.class},
                "whoami.akamai.net",
                7
        );
        try {
            invokeStatic(
                    "parseFirstARecord",
                    new Class<?>[]{byte[].class, int.class, int.class},
                    query,
                    query.length,
                    8
            );
            fail("Expected a transaction ID mismatch");
        } catch (java.lang.reflect.InvocationTargetException expected) {
            assertTrue(expected.getCause().getMessage().contains("ID"));
        }
    }

    @Test
    public void validatesIpAddressesWithoutGuessing() throws Exception {
        assertTrue((Boolean) invokeStatic("isIpv4", new Class<?>[]{String.class}, "223.5.5.5"));
        assertFalse((Boolean) invokeStatic("isIpv4", new Class<?>[]{String.class}, "999.1.1.1"));
        assertFalse((Boolean) invokeStatic("isIpv4", new Class<?>[]{String.class}, "not-an-ip"));
        assertTrue((Boolean) invokeStatic("isIpv6", new Class<?>[]{String.class}, "2400:3200::1"));
        assertFalse((Boolean) invokeStatic("isIpv6", new Class<?>[]{String.class}, "223.5.5.5"));
    }

    @Test
    public void flagsOnlySuspiciousPublicAnswers() throws Exception {
        for (String ip : new String[]{"0.0.0.0", "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.1.1", "::1"}) {
            assertTrue(ip, (Boolean) invokeStatic("isSuspiciousPublicAnswer", new Class<?>[]{String.class}, ip));
        }
        for (String ip : new String[]{"223.5.5.5", "172.32.0.1", "8.8.8.8", "2400:3200::1"}) {
            assertFalse(ip, (Boolean) invokeStatic("isSuspiciousPublicAnswer", new Class<?>[]{String.class}, ip));
        }
    }
}
