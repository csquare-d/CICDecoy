FROM cgr.dev/chainguard/go:latest@sha256:6f5816885d51695ea2bc2713a1bee2d411071267c8f9d5375900974a4124cda2 AS build
WORKDIR /src
COPY . .
RUN go mod tidy && go mod download
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /cicdecoy .

FROM cgr.dev/chainguard/kubectl:latest@sha256:c66e0a187daeb3e8fdc70f18e0415e139f460f0cfb6ae0266be4f8f9c9ec9c9e

COPY --from=build /cicdecoy /usr/local/bin/cicdecoy

ENTRYPOINT ["cicdecoy"]
