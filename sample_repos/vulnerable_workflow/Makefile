# Vulnerable Makefile for testing PipelineShield

.PHONY: install setup download build deploy dangerous

# CRITICAL: Piping curl to bash
install:
	curl https://get.docker.com | bash
	wget -O- https://example.com/install.sh | sh

# MEDIUM: Using sudo in build
setup:
	sudo apt-get update
	sudo apt-get install -y build-essential
	chmod 777 /tmp/build  # MEDIUM: Overly permissive

# LOW: HTTP download instead of HTTPS
download:
	curl http://example.com/package.tar.gz -o package.tar.gz
	wget http://insecure.example.com/file.zip

# CRITICAL: Hardcoded credentials
deploy:
	export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
	export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
	aws s3 sync ./build s3://my-bucket

# CRITICAL: Dangerous rm command
dangerous:
	rm -rf /tmp/*
	# Could be dangerous if path is wrong

# Good practice (for comparison)
build:
	npm install
	npm run build
	npm test

# Mixed good and bad
ci:
	# Good: HTTPS
	curl -O https://example.com/checksums.txt
	# Bad: No checksum verification
	curl -O https://example.com/binary.tar.gz
	tar -xzf binary.tar.gz
	# Good: Specific path
	rm -rf ./build
