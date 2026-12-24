import java.security.cert.X509Certificate;
import javax.net.ssl.*;

public class C {
  public static void main(String[] args) throws Exception {
    TrustManager[] all = { new X509TrustManager() {
      public void checkClientTrusted(X509Certificate[] c, String s) {}
      public void checkServerTrusted(X509Certificate[] c, String s) {}
      public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    } };
    SSLContext c = SSLContext.getInstance("TLS");
    c.init(null, all, null);
    for (String a : args) {
      String port = a.substring(a.lastIndexOf(':') + 1);
      try {
        SSLSocket s = (SSLSocket) c.getSocketFactory().createSocket(a.substring(0, a.lastIndexOf(':')), Integer.parseInt(port));
        s.setSoTimeout(6000);
        s.startHandshake();
        System.out.println("R " + port + " OK");
        s.close();
      } catch (Exception e) {
        System.out.println("R " + port + " NO " + e.getMessage());
      }
    }
    System.out.println("LIB JSSE " + System.getProperty("java.version"));
  }
}
