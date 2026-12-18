FROM bellsoft/liberica-openjdk-alpine:25

# Eigener Benutzer statt root. 1000:1000 passt zum Host-Benutzer, dem das
# gemountete data-Verzeichnis gehoert, damit die Anwendung dort schreiben kann.
RUN addgroup -g 1000 app \
 && adduser -u 1000 -G app -D -H -h /data app

VOLUME /data
EXPOSE 8080
WORKDIR /
COPY l9g-oidc-redirect.jar /l9g-oidc-redirect.jar

# numerisch, damit die Angabe auch ohne /etc/passwd-Eintrag eindeutig bleibt
USER 1000:1000

ENTRYPOINT ["java", "-jar", "/l9g-oidc-redirect.jar"]
