package l9g.oidc.redirect;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Minimal OIDC provider: discovery document, JWKS and token endpoint. The
 * application fetches discovery and JWKS at startup and exchanges the
 * authorization code at the token endpoint.
 */
public final class IdpStub
{
  private static final HttpServer SERVER;

  private static volatile Map<String, String> lastTokenRequest = Map.of();

  static
  {
    try
    {
      SERVER = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
      SERVER.createContext("/realms/test/.well-known/openid-configuration",
        exchange -> respond(exchange, discovery()));
      SERVER.createContext("/realms/test/certs",
        exchange -> respond(exchange, TestKeys::jwksJson));
      SERVER.createContext("/realms/test/token", IdpStub::token);
      SERVER.start();
    }
    catch(Exception e)
    {
      throw new ExceptionInInitializerError(e);
    }
  }

  private IdpStub()
  {
  }

  public static String issuer()
  {
    return "http://localhost:" + SERVER.getAddress().getPort() + "/realms/test";
  }

  public static String discoveryUri()
  {
    return issuer() + "/.well-known/openid-configuration";
  }

  public static Map<String, String> lastTokenRequest()
  {
    return lastTokenRequest;
  }

  private static String discovery()
  {
    return """
      {
        "issuer": "%1$s",
        "authorization_endpoint": "%1$s/auth",
        "token_endpoint": "%1$s/token",
        "userinfo_endpoint": "%1$s/userinfo",
        "end_session_endpoint": "%1$s/logout",
        "jwks_uri": "%1$s/certs",
        "frontchannel_logout_session_supported": true,
        "frontchannel_logout_supported": true,
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "response_types_supported": ["code"]
      }""".formatted(issuer());
  }

  private static void token(HttpExchange exchange)
    throws IOException
  {
    String body = new String(exchange.getRequestBody().readAllBytes(),
      StandardCharsets.UTF_8);
    Map<String, String> form = new LinkedHashMap<>();
    for(String pair : body.split("&"))
    {
      String[] kv = pair.split("=", 2);
      form.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8),
        kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "");
    }
    lastTokenRequest = form;

    try
    {
      String sid = "sid-" + form.get("code");
      String idToken = TestKeys.signedJwt(
        "{\"iss\":\"" + issuer() + "\",\"sub\":\"user-1\",\"aud\":\"redirect-client\","
        + "\"sid\":\"" + sid + "\",\"preferred_username\":\"tuser\"}");
      String accessToken = TestKeys.signedJwt(
        "{\"iss\":\"" + issuer() + "\",\"sub\":\"user-1\",\"sid\":\"" + sid + "\"}");
      respond(exchange, """
        {"access_token":"%s","id_token":"%s","refresh_token":"%s",
         "token_type":"Bearer","expires_in":300,"scope":"openid profile",
         "session_state":"%s","not-before-policy":0}"""
        .formatted(accessToken, idToken, accessToken, sid));
    }
    catch(Exception e)
    {
      exchange.sendResponseHeaders(500, -1);
      exchange.close();
    }
  }

  private static void respond(HttpExchange exchange, String json)
    throws IOException
  {
    byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().add("Content-Type", "application/json");
    exchange.sendResponseHeaders(200, bytes.length);
    exchange.getResponseBody().write(bytes);
    exchange.close();
  }

  private static void respond(HttpExchange exchange, ThrowingSupplier json)
    throws IOException
  {
    try
    {
      respond(exchange, json.get());
    }
    catch(IOException e)
    {
      throw e;
    }
    catch(Exception e)
    {
      throw new IOException(e);
    }
  }

  @FunctionalInterface
  private interface ThrowingSupplier
  {
    String get()
      throws Exception;
  }

}
