FROM bellsoft/liberica-openjdk-alpine:21
VOLUME /data
EXPOSE 8080
WORKDIR /
COPY l9g-oidc-redirect.jar /l9g-oidc-redirect.jar
ENTRYPOINT ["java", "-jar", "/l9g-oidc-redirect.jar"]
