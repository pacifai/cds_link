# Cross-Domain Solution

This directory includes information and code about a Cross-Domain Solution
interfacing a Weights Enclave to an External environment in an [SL5](https://sl5.org/) data center.

It is designed to have the following properties:
* Resilience to threat actors that can observe, inject, corrupt, or drop packets.
* Resilience to side-channel attacks aimed at uncovering the data being transmitted.
* Resilience to exfiltration of weights from the Weights Enclave.
* Operation at line speed (or close to it).

This specific directory contains the following elements:
 - **Overview.pptx** - A presentation overviewing the approach, together with some sample experimental findings.
 - **src** - Source code for a python implementation of the approach, together with a rigorous testing and benchmarking regime, and documentation for the programmatic use of the channel.

# Note
Much of this code is Claude generated from author designs.