CC := gcc
BUILD_DIR := build

TARGETS := \
	$(BUILD_DIR)/vuln_noprot \
	$(BUILD_DIR)/vuln_nx \
	$(BUILD_DIR)/vuln_canary \
	$(BUILD_DIR)/vuln_pie \
	$(BUILD_DIR)/vuln_full

.PHONY: all clean

all: $(BUILD_DIR) $(TARGETS)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# 1. Baseline: no NX, no Canary, no PIE, no RELRO
$(BUILD_DIR)/vuln_noprot: vuln.c
	$(CC) -m32 -O0 -fno-stack-protector -z execstack -no-pie -Wl,-z,norelro -o $@ $<

# 2. NX enabled (DEP) + Partial RELRO
$(BUILD_DIR)/vuln_nx: vuln.c
	$(CC) -m32 -O0 -fno-stack-protector -z noexecstack -no-pie -Wl,-z,relro -o $@ $<

# 3. Stack Canary + NX
$(BUILD_DIR)/vuln_canary: vuln.c
	$(CC) -m32 -O0 -fstack-protector-all -z noexecstack -no-pie -Wl,-z,relro -o $@ $<

# 4. PIE + NX (Partial RELRO, no Canary)
$(BUILD_DIR)/vuln_pie: vuln.c
	$(CC) -m32 -O0 -fno-stack-protector -z noexecstack -fPIE -pie -Wl,-z,relro,-z,lazy -o $@ $<

# 5. Full hardened: Full RELRO + Canary + NX + PIE
$(BUILD_DIR)/vuln_full: vuln.c
	$(CC) -m32 -O0 -fstack-protector-all -z noexecstack -fPIE -pie -Wl,-z,relro,-z,now -o $@ $<

clean:
	rm -rf $(BUILD_DIR)
