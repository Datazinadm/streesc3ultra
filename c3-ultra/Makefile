CXX      = g++
CXXFLAGS = -O3 -march=native -pthread -std=c++17 -D_GNU_SOURCE -Wall -Wno-unused-parameter -Wno-deprecated-declarations
LDFLAGS  = -lssl -lcrypto -lz
TARGET   = c3
SRC      = src/main.cpp

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRC) $(LDFLAGS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
