FROM rocker/r-ver:4.5.3

COPY . /pkg
RUN R CMD INSTALL /pkg && rm -rf /pkg

WORKDIR /src
ENTRYPOINT ["Rscript", "-e", "quarry::quarry_main()", "--args"]
CMD ["scan", "."]
