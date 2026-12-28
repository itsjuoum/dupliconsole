FROM duplicati/duplicati-agent:2.4.1.2

USER root
COPY certs/ca.crt /usr/local/share/ca-certificates/dupliconsole-test-ca.crt
RUN update-ca-certificates
