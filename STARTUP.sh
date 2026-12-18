#!/bin/bash
export JAVA_HOME=`/usr/libexec/java_home -v 25`
mvn clean package
docker compose up --build --remove-orphans

