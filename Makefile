#TARGET := x86_64-linux
#RELEASE := release
MODULENAME := classifier
obj-m += $(MODULENAME).o
$(MODULENAME)-objs += main.o $(RUST_LIB)
KDIR := /lib/modules/$(shell uname -r)/build

PWD := $(shell pwd)
BUILD_DIR := $(PWD)/build
#RUST_LIB := ../target/release/libclassifier.a
RUST_LIB := ../libclassifier.o


# Default target: build the module.
all:
	#$(MAKE) -C $(KDIR) M=$(PWD) MO=$(BUILD_DIR) EXTRA_LDFLAGS="$(RUST_LIB)" modules
	$(MAKE) -C $(KDIR) M=$(PWD) MO=$(BUILD_DIR) modules
	cd $(PWD)
	mv $(PWD)/.[!.]*.cmd $(BUILD_DIR)/
	mv *.o $(BUILD_DIR)/
	mv *.symvers $(BUILD_DIR)/
	mv *.order $(BUILD_DIR)/
	mv *.ko $(BUILD_DIR)/
	mv *.mod* $(BUILD_DIR)/

# Clean up build artifacts.
clean:
	$(MAKE) -C $(KDIR) M=$(PWD) MO=$(BUILD_DIR) clean
	rm $(BUILD_DIR)/*
