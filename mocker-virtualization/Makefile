com.docker.virtualization: main.go app_settings.go com.docker.virtualization.entitlements
	go build -o $@ .
	codesign -s - --force --entitlements $@.entitlements $@

.PHONY: clean
clean:
	rm com.docker.virtualization
