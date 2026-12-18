FROM scratch
COPY --chmod=0555 dist/bridge /bridge
COPY --chmod=0444 dist/roots.pem /roots.pem
ENV SSL_CERT_FILE=/roots.pem
USER 65532:65532
ENTRYPOINT ["/bridge"]
