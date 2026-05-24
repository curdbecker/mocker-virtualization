# Usage:
#     make <executable-name> <script.js>
#
# e.g.  make com.example.vmtool trace.js
#       -> produces ./com.example.vmtool with trace.js embedded,
#          signed with ./com.example.vmtool.entitlements
#
# Then deploy: rename the original binary to "<name>_HOOKED" and drop
# this executable in its place under "<name>".
#
# Other targets:  make clean

CC      := cc
CFLAGS  := -Wall -Wextra -O2 -arch arm64e

FRIDA_CFLAGS := -I.
FRIDA_LIBS   := -L. -lfrida-core -lbsm -ldl -lm -lresolv -Wl,-framework,Foundation,-framework,CoreFoundation,-framework,AppKit

# First non-"clean" goal is the executable, second is the script.
GOALS  := $(filter-out clean,$(MAKECMDGOALS))
EXE    := $(firstword $(GOALS))
SCRIPT := $(word 2,$(GOALS))

ifneq ($(GOALS),)
  ifeq ($(SCRIPT),)
    $(error usage: make <executable> <script.js>  (got: "$(MAKECMDGOALS)"))
  endif

  trace.bundle.js: $(SCRIPT) node_modules
		npx frida-compile -S -c $(SCRIPT) -o $@ -B iife

  node_modules: package.json
		npm install

  # Embed the script
  trace_js.h: trace.bundle.js
		xxd -n trace_js -i trace.bundle.js > $@

  # Build the executable under whatever name was asked for, signed
  # with a sibling "<name>.entitlements" file.
  $(EXE): clean vzinject.c trace_js.h trace.bundle.js
		$(CC) $(CFLAGS) $(FRIDA_CFLAGS) -o $@ vzinject.c $(FRIDA_LIBS)
		codesign -s - --force --entitlements $@.entitlements $@

  # Absorb the script-name goal so `make` doesn't try to build it
  # (and doesn't print "Nothing to be done").
  $(SCRIPT): ;
endif

.PHONY: clean
clean:
	rm -f trace_js.h trace.bundle.js
