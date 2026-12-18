#!/bin/bash

export JAVA_HOME=`/usr/libexec/java_home -v 25`

( cd ..; mvn clean package  )
cp ../target/l9g-oidc-redirect.jar .
docker build -t l9g-oidc-redirect:latest .
