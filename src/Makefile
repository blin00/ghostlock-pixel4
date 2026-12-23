API ?= 35

# Auto-detect NDK
ifeq ($(OS),Windows_NT)
  NDK_ROOT ?= $(subst \,/,$(firstword $(wildcard     $(subst \,/,$(LOCALAPPDATA))/Android/Sdk/ndk/*     $(subst \,/,$(ANDROID_HOME))/ndk/*     D:/AndroidSDK/ndk/*)))
  override NDK_ROOT := $(subst \,/,$(NDK_ROOT))
  PREBUILT := windows-x86_64
  CLANG_BASE := aarch64-linux-android$(API)-clang
  CLANGXX_BASE := aarch64-linux-android$(API)-clang++
  NDK_CC := $(NDK_ROOT)/toolchains/llvm/prebuilt/$(PREBUILT)/bin/$(CLANG_BASE).cmd
  NDK_CXX := $(NDK_ROOT)/toolchains/llvm/prebuilt/$(PREBUILT)/bin/$(CLANGXX_BASE).cmd
else
  NDK_ROOT ?= $(or $(ANDROID_NDK_HOME),$(ANDROID_NDK_ROOT),$(wildcard $(HOME)/android-ndk-r29),$(wildcard $(HOME)/android-ndk-cache/android-ndk-r29))
  UNAME_S := $(shell uname -s)
  PREBUILT := $(if $(filter Darwin,$(UNAME_S)),darwin-x86_64,linux-x86_64)
  NDK_CC := $(NDK_ROOT)/toolchains/llvm/prebuilt/$(PREBUILT)/bin/aarch64-linux-android$(API)-clang
  NDK_CXX := $(NDK_ROOT)/toolchains/llvm/prebuilt/$(PREBUILT)/bin/aarch64-linux-android$(API)-clang++
endif

CXX_SRCS := \
  core/main.cpp \
  core/attack/ops.cpp \
  core/profile/entry.cpp \
  core/memory/address_space.cpp \
  core/race/threads.cpp \
  core/route/sigreturn_stack_route.cpp \
  core/route/select_stack_write.cpp \
  core/route/sigreturn/sigreturn_holder.cpp \
  core/route/sigreturn/kaslr_slide.cpp \
  core/profile/binary.cpp \
  core/support/util.cpp \
  core/session/exploit_session.cpp \
  core/session/root_child_frontend.cpp \
  core/session/backend/backend_steps.cpp \
  core/session/backend/cve_2026_43499_sigreturn_backend.cpp \
  core/session/handoff_probe.cpp \
  core/session/victim_process.cpp \
  core/session/victim_context.cpp \
  core/session/runtime_config.cpp \
  core/support/native_resource.cpp \
  core/support/run_state.cpp

BUILD_ROOT ?= ../build
NATIVE_BUILD_DIR := $(BUILD_ROOT)/native
CXX_OBJS := $(patsubst %.cpp,$(NATIVE_BUILD_DIR)/%.o,$(CXX_SRCS))

HDRS := $(wildcard core/*.h core/*.hpp core/*/*.h core/*/*.hpp) \
  core/route/sigreturn/kaslr_slide.h

TARGET_CONFIG ?= kernel/target.h

COMMON_FLAGS := -O2 -flto -Wall -Wextra -Wconversion -Wsign-conversion \
  -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function \
  -Icore -DTARGET_CONFIG_H=\"$(TARGET_CONFIG)\"
CXXFLAGS := $(COMMON_FLAGS) -std=c++23 -fno-rtti
LDFLAGS := -fPIE -pie -pthread -flto -static-libstdc++

HOST_CXX ?= c++
HOST_CXXFLAGS := -std=c++23 -fno-rtti -Wall -Wextra -Wconversion -Wsign-conversion
HOST_BUILD_DIR := $(BUILD_ROOT)/host-test
LSPRIVILEGE_BIN := $(NATIVE_BUILD_DIR)/lsprivilege

.PHONY: all lsprivilege clean native-host-tests

all: lsprivilege

lsprivilege: $(LSPRIVILEGE_BIN)

$(LSPRIVILEGE_BIN): $(CXX_OBJS) Makefile
	@echo "Using NDK compiler: $(NDK_CC)"
	@echo "Using NDK C++ compiler/linker: $(NDK_CXX)"
	@echo "Target config: $(TARGET_CONFIG)"
	@mkdir -p $(dir $@)
	$(NDK_CXX) $(CXX_OBJS) $(LDFLAGS) -o $@

$(NATIVE_BUILD_DIR)/%.o: %.cpp $(HDRS)
	@mkdir -p $(dir $@)
	$(NDK_CXX) $(CXXFLAGS) -c $< -o $@

HOST_TESTS := sigreturn_stack_route_test address_space_test \
  route_lifecycle_test route_status_test native_resource_test \
  run_state_test runtime_time_test victim_context_test

native-host-tests: $(addprefix $(HOST_BUILD_DIR)/,$(HOST_TESTS))
	@status=0; for test in $^; do $$test || status=1; done; exit $$status

$(HOST_BUILD_DIR)/sigreturn_stack_route_test: core/tests/sigreturn_stack_route_test.cpp core/route/sigreturn_stack_route.cpp core/support/native_resource.cpp
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -pthread -Icore $^ -o $@

$(HOST_BUILD_DIR)/address_space_test: core/tests/address_space_test.cpp core/memory/address_space.cpp
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore $^ -o $@

$(HOST_BUILD_DIR)/route_lifecycle_test: core/tests/route_lifecycle_test.cpp
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore $< -o $@

$(HOST_BUILD_DIR)/route_status_test: core/tests/route_status_test.cpp
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore $< -o $@

$(HOST_BUILD_DIR)/native_resource_test: core/tests/native_resource_test.cpp core/support/native_resource.cpp
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -pthread -Icore $^ -o $@

$(HOST_BUILD_DIR)/run_state_test: core/tests/run_state_test.cpp core/support/run_state.cpp
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore $^ -o $@

$(HOST_BUILD_DIR)/runtime_time_test: core/tests/runtime_time_test.cpp
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore $< -o $@

$(HOST_BUILD_DIR)/victim_context_test: core/tests/victim_context_test.cpp core/session/victim_context.cpp core/support/native_resource.cpp
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -pthread -Icore $^ -o $@

clean:
	rm -rf $(BUILD_ROOT)
