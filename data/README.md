# Manuscript data

| File | Content and provenance |
|---|---|
| functional_rounds.csv, functional_config.json | Recorded round counts and configuration from the 100-client, nine-round functional run reported in the manuscript. In round 1 the rejected count records three clients whose tests include both admission rejections and separate attributable auxiliary violations. |
| accuracy_mnist.csv | Exported per-round classification accuracy for FedAvg, OPA, and Aegis on MNIST. Accuracy is a fraction from 0 to 1. Round 0 is the initial evaluation. |
| accuracy_cifar10s.csv | Exported per-round classification accuracy for the LeNet configuration on CIFAR-10. The FedAvg column is the mean of three runs. Accuracy is a fraction from 0 to 1. |
| scalability_plot_values.csv | Plotted values transcribed at the precision shown in the six-panel scalability figure. Each row reports the fixed and varied settings so the two sweeps can be plotted independently. |
| client_cost_table_values.csv | Values as reported in Table 2 of the Aegis manuscript. OPA and Aegis use local measurements. WhiteCloak values are taken from its Table II, which is a separate experiment. The source column identifies their provenance. |
| blacklist_batch_timings.csv | Timing columns from the 147 measured batches for the joint blacklist benchmark. Each of the seven settings has 21 batches of 50 verified proofs. |
| blacklist_overhead_means.csv | Arithmetic means of the corresponding timing columns grouped by the number of active records and source rounds. The configuration with 64 records from two source rounds is shared by the two panels. |

## Dataset references

- [MNIST database](https://yann.lecun.com/exdb/mnist/).
- [CIFAR-10 dataset](https://www.cs.toronto.edu/~kriz/cifar.html). The manuscript uses the labels CIFAR-10S and CIFAR-10L for two model settings on this dataset.
