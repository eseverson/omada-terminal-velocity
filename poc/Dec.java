// Recover the Omada Software Controller's device-gateway rtty TLS identity.
//
// Run inside (or with the classpath of) an Omada Software Controller install. The controller
// supplies its rtty server certificate, keystore and their passwords as encrypted literals in
// device-gateway-port-local-*.jar; rather than reverse the decryption routine, this calls it
// reflectively on the controller's own classpath.
//
//   javac --release 17 Dec.java
//   java -cp ".:/opt/tplink/EAPController/lib/*" Dec \
//        nJvGN58W7YhR16dfOTe/Kg== AErOp+t+jvKQ70vhvR2xag==
//
// Writes cert.p12 (the PKCS#12 holding CN=localhost <- TP-LINK CA P1 <- tp-link-CA and its key)
// and keystore.bin, and prints the decrypted passwords. Tested against 5.15.24.19.
//
// SPDX-License-Identifier: MIT
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;

public class Dec {
    public static void main(String[] args) throws Exception {
        // 1. The password literals, through the controller's own decryptor.
        Class<?> crypt = Class.forName("com.tplink.smb.omada.common.util.b.b");
        for (String name : new String[] {"e", "a", "c"}) {
            Method m;
            try {
                m = crypt.getDeclaredMethod(name, String.class);
            } catch (NoSuchMethodException e) {
                continue;
            }
            m.setAccessible(true);
            for (String arg : args) {
                try {
                    System.out.println(name + "(" + arg + ") = " + m.invoke(null, arg));
                } catch (Exception e) {
                    System.out.println(name + "(" + arg + ") threw " + e.getCause());
                }
            }
        }

        // 2. The certificate and keystore blobs. Not files: static accessors returning
        //    MIME-base64 of the real bytes. ssl/server.p12 in the jar is an unused decoy.
        Class<?> gw = Class.forName("com.tplink.smb.omada.device.gateway.a$a");
        String[] names = {"b", "a"};
        String[] out = {"cert.p12", "keystore.bin"};
        for (int i = 0; i < names.length; i++) {
            Method m = gw.getDeclaredMethod(names[i]);
            m.setAccessible(true);
            Object r = m.invoke(null);
            if (r == null) {
                System.out.println(names[i] + " -> null");
                continue;
            }
            byte[] raw = Base64.getMimeDecoder().decode(((String) r).trim());
            Files.write(Paths.get(out[i]), raw);
            System.out.println(names[i] + " -> " + out[i] + " (" + raw.length + " bytes)");
        }
    }
}
