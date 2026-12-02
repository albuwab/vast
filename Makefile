.PHONY: build test vet image integration conf demo demo-down clean

build:
	go build -o bin/vast ./cmd/vast

test:
	go test ./...

vet:
	go vet ./...
	go vet -tags integration ./test/integration/

image:
	docker build -t vast:dev .

# Spins up server + 4 clients in Docker; takes about 90 seconds.
integration:
	go test -tags integration -count=1 -v ./test/integration/

conf: build
	./bin/vast genconf -out conf -peers alice,bob

demo: conf
	docker compose -f deploy/docker-compose.yml up --build

demo-down:
	docker compose -f deploy/docker-compose.yml down

clean:
	rm -rf bin conf
